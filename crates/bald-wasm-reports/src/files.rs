use anyhow::{Result, ensure};
use bald_input_load::InputContext;
use bald_output_io::OutputTransaction;
use bald_wasm_options::thin_outputs::{check_inputs, contains_destination, destination_key, report_paths};
use bald_wasm_options::{Options, names_stdout};
use std::path::{Path, PathBuf};

type CachePaths = bald_cache_path_policy::CachePaths;

#[inline]
pub fn has_files(opts: &Options) -> bool {
    opts.map.is_some()
        || opts.why_extract.is_some()
        || opts.time_trace.is_some()
        || opts.reproduce.is_some()
        || opts.dependency_file.is_some()
        || opts.lto_object.is_some()
}

pub fn explicit_cache(opts: &Options) -> Result<Option<CachePaths>> {
    let cache = CachePaths::explicit(&bald_env::cache(opts.cache.as_deref(), false));
    if let Some(paths) = &cache {
        let trace = opts.time_trace_file();
        for path in report_paths(opts, trace.as_deref())
            .into_iter()
            .flatten()
            .chain([&opts.output].into_iter().chain(&opts.aux_files).map(PathBuf::as_path))
            .chain([opts.lto_library.as_deref(), opts.lto_backend.as_deref()].into_iter().flatten())
        {
            paths.check_declared(path)?;
        }
    }
    Ok(cache)
}

#[inline]
pub fn check_outputs(opts: &Options, cache: Option<&Path>, context: &InputContext<'_>) -> Result<()> {
    if names_stdout(&opts.output) {
        ensure!(
            !opts.trace
                && opts.trace_symbols.is_empty()
                && !opts.print_map
                && !opts.print_gc
                && !opts.map.as_deref().is_some_and(names_stdout)
                && !opts.why_extract.as_deref().is_some_and(names_stdout),
            "cannot write both a WebAssembly module and text reports to standard output"
        );
    }
    if !has_files(opts) {
        return Ok(());
    }
    let trace = opts.time_trace_file();
    let mut claimed = vec![destination_key(&opts.output)?];
    let cache = cache.and_then(|path| CachePaths::explicit(&bald_env::CacheMode::Path(path.to_owned())));
    for path in report_paths(opts, trace.as_deref()).into_iter().flatten() {
        ensure!(!path.is_dir(), "output artifact path {} is a directory", path.display());
        let key = destination_key(path)?;
        ensure!(
            !contains_destination(&claimed, &key),
            "output artifact path {} is used more than once",
            path.display()
        );
        if let Some(cache) = &cache {
            cache.check_declared(path)?;
        }
        claimed.push(key);
    }
    check_inputs(
        &claimed[1..],
        opts.inputs.iter().map(|(path, _)| path).chain(&opts.aux_files).chain(&cached_dependencies(context)),
    )
}

fn cached_dependencies(context: &InputContext<'_>) -> Vec<PathBuf> {
    let Some(loaded) = context.cache_read().loaded() else { return Vec::new() };
    let ledger = bald_input_cache_notes::dependencies::Ledger::new(true);
    ledger.restore(loaded.notes, loaded.notes_off);
    ledger.snapshot()
}

pub fn check_saved_outputs(
    opts: &Options,
    reports: Option<&OutputTransaction>,
    dependencies: &[PathBuf],
    cache: Option<&Path>,
    files: &[(PathBuf, PathBuf)],
) -> Result<()> {
    if files.is_empty() {
        return Ok(());
    }
    let trace = opts.time_trace_file();
    let mut claimed = report_paths(opts, trace.as_deref())
        .into_iter()
        .flatten()
        .chain(reports.map_or_else(Vec::new, OutputTransaction::paths).iter().map(PathBuf::as_path))
        .map(destination_key)
        .collect::<Result<Vec<_>>>()?;
    claimed.push(destination_key(&opts.output)?);
    if let Some(state) = &opts.thin_outputs {
        claimed.extend(state.destinations.lock().unwrap().iter().cloned());
    }
    let first_saved = claimed.len();
    let cache = cache.map_or_else(
        || CachePaths::explicit(&bald_env::cache(opts.cache.as_deref(), false)),
        |path| CachePaths::explicit(&bald_env::CacheMode::Path(path.to_owned())),
    );
    for (_, path) in files {
        let key = destination_key(path)?;
        ensure!(
            !contains_destination(&claimed, &key),
            "output artifact path {} is used more than once (--save-temps)",
            path.display()
        );
        if let Some(cache) = &cache {
            cache.check_declared(path)?;
        }
        claimed.push(key);
    }
    check_inputs(
        &claimed[first_saved..],
        dependencies.iter().chain(&opts.aux_files).chain(opts.lto_library.iter()).chain(opts.lto_backend.iter()),
    )
}

#[inline]
pub fn dependency_order(opts: &Options, dependencies: Vec<PathBuf>) -> Vec<PathBuf> {
    if opts.dependency_file.is_none() {
        return Vec::new();
    }
    dependencies.into_iter().filter(|path| !opts.aux_files.contains(path)).collect()
}

fn write_depfile(opts: &Options, dependencies: &[PathBuf], transaction: &OutputTransaction) -> Result<()> {
    if let Some(path) = &opts.dependency_file {
        let dependencies_without_aux;
        let dependencies = if opts.aux_files.is_empty() {
            dependencies
        } else {
            dependencies_without_aux = dependency_order(opts, dependencies.to_vec());
            &dependencies_without_aux
        };
        bald_driver_reports::write_dependency_file(path, &opts.output, dependencies, &opts.aux_files, transaction)?;
    }
    Ok(())
}

pub fn prepare_cached_depfile(opts: &Options, context: &InputContext<'_>) -> Result<Option<OutputTransaction>> {
    if opts.dependency_file.is_none() || context.cache_read().loaded().is_none() {
        return Ok(None);
    }
    let transaction = OutputTransaction::default();
    write_depfile(opts, &cached_dependencies(context), &transaction)?;
    transaction.publish()?;
    Ok(Some(transaction))
}

pub fn finish(
    opts: &Options,
    diagnostics: &bald_args_diagnostics::Diagnostics,
    dependencies: &[PathBuf],
    timer: &bald_timing::Timer,
    transaction: &OutputTransaction,
    succeeded: bool,
    cache: Option<&Path>,
) -> Result<()> {
    let trace = opts.time_trace_file();
    let written = transaction.paths();
    let cache = cache.map_or_else(
        || CachePaths::explicit(&bald_env::cache(opts.cache.as_deref(), false)),
        |path| CachePaths::explicit(&bald_env::CacheMode::Path(path.to_owned())),
    );
    let thin = opts.thin_outputs.as_ref().map(|state| state.destinations.lock().unwrap());
    for path in &written {
        if let Some(cache) = &cache {
            cache.check_declared(path)?;
        }
        if let Some(thin) = &thin {
            ensure!(
                !contains_destination(thin, &destination_key(path)?),
                "output artifact path {} is used more than once (ThinLTO)",
                path.display()
            );
        }
    }
    let keys = report_paths(opts, trace.as_deref())
        .into_iter()
        .flatten()
        .map(destination_key)
        .chain(written.iter().map(|path| destination_key(path)))
        .collect::<Result<Vec<_>>>()?;
    ensure!(
        !contains_destination(&keys, &destination_key(&opts.output)?),
        "a report would replace the WebAssembly output"
    );
    check_inputs(&keys, dependencies)?;
    if let Some(path) = trace.as_deref() {
        bald_timing::write_time_trace(path, 0, timer.samples(), transaction)?;
    }
    if let Some(path) = &opts.reproduce {
        let argv: Vec<_> = opts.command_line.iter().map(String::as_str).collect();
        let program = std::env::args_os().next();
        let replay = match bald_args_spelling::program::name(program.as_deref()) {
            Some("bald-wasm" | "bald-wasm-lto") => "bald-wasm @response.txt\n",
            _ => "bald --flavor wasm-ld @response.txt\n\nFor the standalone linker, run bald-wasm @response.txt.\n",
        };
        bald_reproduce::write(
            path,
            &opts.output,
            &opts.aux_files,
            dependencies.iter().cloned(),
            &argv,
            bald_args_spelling::program::cli_version(env!("CARGO_PKG_VERSION")),
            replay,
            transaction,
            None,
            false,
            false,
            &[],
            |path, error| diagnostics.warn(format_args!("cannot reproduce {}: {error}", path.display())),
        )?;
    }
    if succeeded {
        write_depfile(opts, dependencies, transaction)?;
    }
    transaction.publish()
}
