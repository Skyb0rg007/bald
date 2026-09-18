//! wasm32/wasm64 linker. Unsupported semantics fail before publishing output.
#![forbid(unsafe_code)]
mod link;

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

use anyhow::{Context, Result, ensure};

pub use bald_wasm_options::Options;

/// Link once in a command-line process that will exit after this call.
/// Completed LLVM graphs and caller-participating worker pools may be reclaimed
/// by process exit. Reusable hosts
/// should call `run`, which retains normal per-call cleanup.
pub fn run_one_shot(args: &[&str]) -> Result<()> {
    run_with_lifetime(args, true)
}

fn run_with_lifetime(args: &[&str], process_lifetime: bool) -> Result<()> {
    use std::io::IsTerminal;
    let color = args
        .iter()
        .take_while(|arg| **arg != "--")
        .fold(false, |color, arg| match *arg {
            "--color-diagnostics" | "--color-diagnostics=always" => true,
            "-color-diagnostics" | "-color-diagnostics=always" => true,
            "--no-color-diagnostics" | "--color-diagnostics=never" => false,
            "-no-color-diagnostics" | "-color-diagnostics=never" => false,
            "--color-diagnostics=auto" => std::io::stderr().is_terminal(),
            "-color-diagnostics=auto" => std::io::stderr().is_terminal(),
            _ => color,
        });
    run_impl(args, process_lifetime).map_err(|error| {
        if color {
            anyhow::anyhow!("\x1b[1;31merror:\x1b[0m {error:#}")
        } else {
            error
        }
    })
}

fn run_impl(args: &[&str], process_lifetime: bool) -> Result<()> {
    let Some((opts, diagnostics)) = bald_wasm_args::parse(args, process_lifetime)? else {
        return Ok(());
    };
    let link::Linked {
        mut bytes,
        validation,
        staged,
        prepared,
    } = link::link(&opts, &diagnostics)?;
    if opts.lto_worker.index_only {
        return Ok(());
    }
    if let Some(build_id) = &opts.build_id {
        build_id.append(&mut bytes)?;
    }
    ensure!(
        !opts.fatal_warnings || diagnostics.warnings() == 0,
        "link failed because --fatal-warnings is enabled ({} warnings)",
        diagnostics.warnings()
    );
    if let Some(staged) = staged {
        debug_assert!(opts.build_id.is_none() && validation.is_none() && !opts.relocatable);
        return staged.finish(&bytes, opts.threads, &opts.output);
    }
    // Validation catches malformed instruction streams as well as linker mistakes.
    // Keep this enabled until the backend's object validation is comprehensive.
    if opts.relocatable {
        crate::parse::parse("<relocatable output>".into(), &bytes)
            .context("validating relocatable output metadata")?;
    }
    let validated = if let Some((core_end, validation)) = validation {
        // The core remains immutable: metadata and build IDs only append custom
        // sections. Complete validation without rescanning the checked prefix.
        validate::after_core(&bytes, core_end, validation)
    } else {
        validate::validate(&bytes, opts.threads)
    };
    validated.context("linked WebAssembly module failed validation")?;
    if let Some(prepared) = prepared {
        return prepared?.finish(&bytes, &opts.output);
    }
    // Atomic publication also preserves an existing output on any earlier failure.
    let parent = opts
        .output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    let mut tmp = tempfile::NamedTempFile::new_in(parent).context("creating WebAssembly output")?;
    std::io::Write::write_all(&mut tmp, &bytes)?;
    tmp.persist(&opts.output)
        .with_context(|| format!("writing {}", opts.output.display()))?;
    Ok(())
}

use bald_wasm_features::features;

use bald_wasm_parse::parse;

use bald_wasm_partial::partial;

use bald_wasm_reports::reports;

use bald_wasm_validate::validate;

use bald_wasm_wrap::wrap;
