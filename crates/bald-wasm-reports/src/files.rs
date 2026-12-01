use anyhow::Result;
use bald_input_load::InputContext;
use bald_output_io::OutputTransaction;
use bald_wasm_options::Options;
use std::path::PathBuf;

#[inline]
pub fn check_dependency_cache(opts: &Options, cache_path: Option<&std::path::Path>) -> Result<()> {
    if let Some((path, cache)) = opts.dependency_file.as_ref().zip(cache_path)
        && let Some(paths) = bald_cache_path_policy::CachePaths::explicit(&bald_env::CacheMode::Path(cache.to_owned()))
    {
        paths.check_declared(path)?;
    }
    Ok(())
}

#[inline]
pub fn check_dependency_destination(opts: &Options) -> Result<()> {
    let Some(path) = &opts.dependency_file else { return Ok(()) };
    let key = bald_output_io::path_key(path)?;
    let default_trace = opts.output.with_extension("time-trace.json");
    for output in [
        Some(&opts.output),
        opts.map.as_ref(),
        opts.why_extract.as_ref(),
        opts.time_trace.as_ref().map(|path| if path.as_os_str().is_empty() { &default_trace } else { path }),
        opts.reproduce.as_ref(),
        opts.lto_object.as_ref(),
    ]
    .into_iter()
    .flatten()
    {
        anyhow::ensure!(
            path != output && bald_output_io::path_key(output).ok().as_ref() != Some(&key),
            "output artifact path {} is used more than once",
            path.display()
        );
    }
    Ok(())
}

#[inline]
pub fn dependencies(opts: &Options, context: &InputContext<'_>) -> Vec<PathBuf> {
    if opts.dependency_file.is_none() {
        return Vec::new();
    }
    // The parser's inputs are appended by the writer, whether or not
    // the cache recorder also opened them to track their identities.
    context.forget_dependencies(&opts.aux_files);
    context.dependencies()
}

pub fn write_dependencies(
    opts: &Options,
    dependencies: &[PathBuf],
    publish: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let Some(path) = &opts.dependency_file else { return publish() };
    let transaction = OutputTransaction::default();
    bald_driver_reports::write_dependency_file(path, &opts.output, dependencies, &opts.aux_files, &transaction)?;
    // Keep the old depfile available for rollback until the image is published.
    transaction.publish()?;
    publish()?;
    transaction.commit()?;
    Ok(())
}

#[inline]
pub fn reproduce(
    opts: &Options,
    diagnostics: &bald_args_diagnostics::Diagnostics,
    context: &InputContext<'_>,
) -> Result<()> {
    let Some(path) = &opts.reproduce else { return Ok(()) };
    let transaction = OutputTransaction::default();
    let argv: Vec<_> = opts.command_line.iter().map(String::as_str).collect();
    bald_reproduce::write(
        path,
        &opts.output,
        &opts.aux_files,
        context.dependencies(),
        &argv,
        env!("CARGO_PKG_VERSION"),
        &transaction,
        None,
        false,
        false,
        &[],
        |path, error| diagnostics.warn(format_args!("cannot reproduce {}: {error}", path.display())),
    )?;
    transaction.commit()?;
    Ok(())
}
