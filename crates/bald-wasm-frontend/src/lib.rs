//! wasm32/wasm64 linker. Unsupported semantics fail before publishing output.
#![forbid(unsafe_code)]
mod link;
mod relink;

use anyhow::Result;
use bald_input_cache_io::output_digest::OutputDigests;

#[cfg(feature = "fuzzing")]
use bald_wasm_parse::parse;

/// Parser entry points used by the separate cargo-fuzz workspace.
#[cfg(feature = "fuzzing")]
pub fn fuzz_input(bytes: &[u8]) {
    if let Ok(object) = crate::parse::parse("fuzz.o".into(), bytes) {
        for (index, symbol) in object.symbols.iter().enumerate() {
            let _ = object.is_called_directly(index);
            let _ = object.discarded(symbol);
        }
        for reference in object.global_refs.iter().flatten() {
            let _ = object.initializer_symbol(reference);
        }
    }
    let _ = bald_wasm_archive::archive::Lazy::new("fuzz.o", bytes);
    let _ = bald_wasm_dso::dso::Library::parse(std::path::Path::new("fuzz.so"), bytes);
}

/// Link once in a command-line process that will exit after this call.
/// Process exit reclaims LLVM graphs and caller-participating worker pools.
pub fn run_one_shot(args: &[&str]) -> Result<()> {
    use std::io::IsTerminal;
    let color = args.iter().take_while(|arg| **arg != "--").fold(false, |color, arg| match *arg {
        "--color-diagnostics" | "--color-diagnostics=always" => true,
        "-color-diagnostics" | "-color-diagnostics=always" => true,
        "--no-color-diagnostics" | "--color-diagnostics=never" => false,
        "-no-color-diagnostics" | "-color-diagnostics=never" => false,
        "--color-diagnostics=auto" => std::io::stderr().is_terminal(),
        "-color-diagnostics=auto" => std::io::stderr().is_terminal(),
        _ => color,
    });
    run_impl(args, true, None).map_err(
        |error| {
            if color { anyhow::anyhow!("\x1b[1;31merror:\x1b[0m {error:#}") } else { error }
        },
    )
}

pub fn run_impl(
    args: &[&str],
    process: bool,
    parsed: Option<(bald_wasm_options::Options, bald_args_diagnostics::Diagnostics)>,
) -> Result<()> {
    let parsed = match parsed {
        Some(parsed) => Some(parsed),
        None => bald_wasm_args::parse_link(args, process)
            .map_err(|e| bald_error::categorize(bald_error_core::ErrorKind::InvalidInvocation, e))?,
    };
    let Some((mut opts, diagnostics)) = parsed else { return Ok(()) };
    if opts.lto_adapter.save_temps && !opts.lto_adapter.index_only {
        opts.saved_lto = Some(std::sync::Arc::new(bald_wasm_options::saved::Saved::new(&opts.output)?));
    }
    opts.record_patch = relink::records_patches(&opts);
    opts.input_trace = (opts.trace || !opts.trace_symbols.is_empty()).then(|| std::sync::Arc::new(Default::default()));
    let recording = process && opts.record_patch && opts.output.as_os_str() != "-";
    // Wait for the previous link's cache even when recording synchronously.
    let _recording = recording.then(|| recording_lock(&opts.output)).flatten();
    let done = (recording && opts.fork).then(|| bald_subprocess::fork_early_exit(&opts.output)).flatten();
    let result = link::link(&opts, &diagnostics, args, done);
    if let Some(trace) = &opts.input_trace {
        trace.flush();
    }
    result
}

/// Block until no other link of `output` is recording its cache, then hold
/// the lock. A forked child inherits it and keeps it until it exits.
fn recording_lock(output: &std::path::Path) -> Option<std::fs::File> {
    let mut path = output.as_os_str().to_owned();
    path.push(".bald-cache.lock");
    let file = std::fs::File::options().create(true).truncate(false).write(true).open(path).ok()?;
    file.lock().ok()?;
    Some(file)
}

/// Write a linked image to the output.
fn publish(
    opts: &bald_wasm_options::Options,
    diagnostics: &bald_args_diagnostics::Diagnostics,
    linked: bald_wasm_output::output::Linked,
    digests: Option<&OutputDigests>,
    reports: Option<&bald_output_io::OutputTransaction>,
) -> Result<()> {
    let bald_wasm_output::output::Linked { mut bytes, staged, .. } = linked;
    if opts.lto_adapter.index_only {
        return Ok(());
    }
    if let Some(build_id) = &opts.build_id {
        build_id.append(&mut bytes)?;
    }
    if opts.fatal_warnings && diagnostics.warnings() != 0 {
        let message = format!("link failed because --fatal-warnings is enabled ({} warnings)", diagnostics.warnings());
        return Err(bald_error::message(bald_error_core::ErrorKind::FatalWarnings, message).into());
    }
    if let Some(saved) = &opts.saved_lto {
        let check = |files: &[(std::path::PathBuf, std::path::PathBuf)]| {
            bald_wasm_reports::files::check_saved_outputs(opts, reports, files)
        };
        let full_image = staged.is_none();
        let mut tmp = if let Some(staged) = staged {
            staged.complete(&bytes)?
        } else {
            let mut tmp = bald_wasm_output::output::temporary_for(&opts.output)?;
            std::io::Write::write_all(&mut tmp, &bytes)?;
            tmp
        };
        std::io::Write::flush(&mut tmp)?;
        if opts.output.as_os_str() == "-" {
            saved.publish(None, check)?;
            return std::io::copy(&mut std::fs::File::open(tmp.path())?, &mut std::io::stdout().lock())
                .map(|_| ())
                .map_err(Into::into);
        }
        if bald_special_output::is_special(&opts.output) {
            saved.publish(None, check)?;
            return bald_special_output::copy_into(tmp.path(), &opts.output);
        }
        saved.publish(Some((tmp.path(), &opts.output)), check)?;
        if full_image && let Some(digests) = digests {
            digests.note_written(&opts.output, &[&bytes]);
        }
        return Ok(());
    }
    if let Some(staged) = staged {
        debug_assert!(opts.build_id.is_none() && !opts.relocatable());
        return staged.finish(&bytes, &opts.output);
    }
    if opts.output.as_os_str() == "-" {
        use std::io::Write;
        return std::io::stdout().lock().write_all(&bytes).map_err(Into::into);
    }
    // Atomic publication also preserves an existing output on any earlier failure.
    let mut tmp = bald_wasm_output::output::temporary_for(&opts.output)?;
    std::io::Write::write_all(&mut tmp, &bytes)?;
    // `-o /dev/null` and friends are written through, never replaced.
    if bald_special_output::is_special(&opts.output) {
        std::io::Write::flush(&mut tmp)?;
        return bald_special_output::copy_into(tmp.path(), &opts.output);
    }
    // The bytes are the output: where the cache needs its digest, hash them.
    if let Some(digests) = digests {
        digests.note_written(&opts.output, &[&bytes]);
    }
    bald_wasm_output::output::publish(tmp, &opts.output)
}
