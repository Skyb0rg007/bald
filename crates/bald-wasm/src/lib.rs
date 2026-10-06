//! wasm32/wasm64 linker. Unsupported semantics fail before publishing output.
#![forbid(unsafe_code)]
mod link;
mod relink;

use anyhow::{Context, Result, ensure};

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
/// Completed LLVM graphs and caller-participating worker pools may be reclaimed
/// by process exit.
pub fn run_one_shot(args: &[&str]) -> Result<()> {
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
    run_impl(args).map_err(|error| {
        if color {
            anyhow::anyhow!("\x1b[1;31merror:\x1b[0m {error:#}")
        } else {
            error
        }
    })
}

fn run_impl(args: &[&str]) -> Result<()> {
    let Some((mut opts, diagnostics)) = bald_wasm_args::parse(args, true)? else {
        return Ok(());
    };
    opts.record_patch = relink::records_patches(&opts);
    link::link(&opts, &diagnostics, args, |linked| {
        publish(&opts, &diagnostics, linked)
    })
}

/// Write a linked image to the output.
fn publish(
    opts: &bald_wasm_options::Options,
    diagnostics: &bald_args_diagnostics::Diagnostics,
    linked: bald_wasm_output::output::Linked,
) -> Result<()> {
    let bald_wasm_output::output::Linked {
        mut bytes, staged, ..
    } = linked;
    if opts.lto_adapter.index_only {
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
        debug_assert!(opts.build_id.is_none() && !opts.relocatable);
        return staged.finish(&bytes, &opts.output);
    }
    // Atomic publication also preserves an existing output on any earlier failure.
    let parent = opts
        .output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    let mut tmp = tempfile::NamedTempFile::new_in(parent).context("creating WebAssembly output")?;
    std::io::Write::write_all(&mut tmp, &bytes)?;
    // `-o /dev/null` and friends are written through, never replaced.
    if bald_special_output::is_special(&opts.output) {
        std::io::Write::flush(&mut tmp)?;
        return bald_special_output::copy_into(tmp.path(), &opts.output);
    }
    tmp.persist(&opts.output)
        .with_context(|| format!("writing {}", opts.output.display()))?;
    Ok(())
}
