//! The `bald` executable: a one-shot process around one `bald::link`.

use bald::{CliFailure, Invocation};
use bald_error::ErrorKind;

#[global_allocator]
static GLOBAL: bald_bumpalloc::Bump = bald_bumpalloc::Bump;

fn main() {
    let completion = match run() {
        Ok(completion) => completion,
        Err(failure) => {
            failure.report();
            std::process::exit(failure.exit_code());
        }
    };
    #[cfg(target_os = "linux")]
    if let Some((storage, workers, inputs)) = completion.quick_exit {
        // A loaded plugin may need exit handlers, which a heap discard skips.
        let plugin = bald_dynamic_library::library::any_opened();
        let heap = bald_bumpalloc::carved_range().filter(|_| !plugin);
        // SAFETY: all link jobs, reports and scoped drops are done; retained
        // pools and storage are never read again. Deferred teardown joins.
        unsafe {
            storage.exit_after_arena_cleanup(
                workers,
                heap,
                &inputs,
                bald_output_unmap::join_deferred,
            )
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = completion;
}

fn run() -> Result<bald::Completion, CliFailure> {
    // Read while this process has one thread: see `umask`. Linux reads it
    // from /proc, when first needed.
    #[cfg(all(unix, not(target_os = "linux")))]
    bald_output_stage::umask();
    bald_memory_advice::clear_inherited_thp_disable();
    if let Err(error) = bald_gcc_lto_route::maybe_run_gcc_make_wrapper() {
        let exit_code = error.exit_code();
        return Err(CliFailure::categorized(
            ErrorKind::Environment,
            error,
            exit_code,
        ));
    }
    let timing_start = std::time::Instant::now();
    bald_bumpalloc::configure_one_shot_process();
    // The expanded command line is both parsed and hashed (keying the
    // null-link fast path).
    let arguments = bald_response::Arguments::load()?;
    let argv: Vec<&str> = arguments.iter().collect();
    // mold's `bald -run COMMAND...`: does not return when it runs.
    bald_run_wrapper::exec_if_requested(argv.first().copied())
        .map_err(|error| CliFailure::categorized(ErrorKind::Environment, error, 1))?;
    let wasm_program_name = std::env::args_os().next().is_some_and(|program| {
        matches!(
            std::path::Path::new(&program)
                .file_stem()
                .and_then(|name| name.to_str()),
            Some("wasm-ld" | "bald-wasm")
        )
    });
    if wasm_program_name
        || argv.first() == Some(&"--wasm")
        || argv
            .iter()
            .any(|arg| matches!(*arg, "-mwasm32" | "-mwasm64"))
        || argv.windows(2).any(|pair| {
            (pair == ["-m", "wasm32"] || pair == ["-m", "wasm64"]) || pair == ["-flavor", "wasm"]
        })
    {
        bald_bumpalloc::prefer_huge_pages();
        bald_wasm::run_one_shot(&argv)
            .map_err(|error| CliFailure::categorized(ErrorKind::InvalidInvocation, error, 1))?;
        return Ok(bald::Completion::default());
    }
    // Unlink this process's working files if it is interrupted. Installed
    // before the link forks: its child inherits it.
    bald_output_stage::cleanup::remove_working_files_on_interrupt();
    bald::link(&argv, Invocation::one_shot_process(timing_start))
}
