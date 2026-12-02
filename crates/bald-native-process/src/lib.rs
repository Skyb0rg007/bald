use bald_error_core::ErrorKind;
use bald_native_types::{CliFailure, Completion, Invocation};

/// Diagnose forced-static builds before loading libraries with dynamic TLS.
#[cfg(target_os = "linux")]
pub fn configure_static_loader_guard() {
    bald_dynamic_library::library::set_process_loader_host(|| {
        anyhow::bail!("bald cannot load shared plugins with static glibc; rebuild without forcing crt-static")
    });
}

pub type WasmLink = fn(&[&str]) -> anyhow::Result<()>;

pub fn main_with_version(
    version: &'static str,
    link: impl Fn(&[&str], Invocation) -> Result<Completion, CliFailure>,
    wasm: Option<WasmLink>,
) {
    bald_args_spelling::program::set_cli_version(version);
    main(link, wasm);
}

#[cfg(unix)]
mod verify;

pub fn main(link: impl Fn(&[&str], Invocation) -> Result<Completion, CliFailure>, wasm: Option<WasmLink>) {
    // Defaults with CLI equivalents are checked after parsing.
    let checked = bald_env::check_always()
        .map_err(|error| CliFailure::new(bald_error::message(ErrorKind::InvalidInvocation, error.to_string())));
    #[cfg(unix)]
    if checked.is_ok()
        && let Some(verifier) = bald_env::verify_output()
    {
        verify::link_then_verify(&verifier);
    }
    let result = checked.and_then(|()| run(link, wasm)).and_then(|completion| {
        bald_env::isolated::complete().map_err(|error| CliFailure::categorized(ErrorKind::Environment, error, 1))?;
        Ok(completion)
    });
    let completion = match result {
        Ok(completion) => completion,
        Err(failure) => {
            let program = std::env::args_os().next();
            let name = if let Some(name @ ("bald" | "bald-elf" | "bald-macho" | "bald-pe")) =
                bald_args_spelling::program::name(program.as_deref())
            {
                name
            } else if bald_args_spelling::program::flavor(program.as_deref())
                == Some(bald_args_spelling::program::Flavor::Macho)
            {
                "ld64.lld"
            } else {
                "bald"
            };
            failure.report_as(name);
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
        unsafe { storage.exit_after_arena_cleanup(workers, heap, &inputs, bald_output_unmap::join_deferred) }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = completion;
}

fn run(
    link: impl Fn(&[&str], Invocation) -> Result<Completion, CliFailure>,
    wasm: Option<WasmLink>,
) -> Result<Completion, CliFailure> {
    // Read while this process has one thread: see `umask`. Linux reads it
    // from /proc, when first needed.
    #[cfg(all(unix, not(target_os = "linux")))]
    bald_output_stage::umask();
    bald_memory_advice::clear_inherited_thp_disable();
    if let Err(error) = bald_gcc_lto_route::maybe_run_gcc_make_wrapper() {
        let exit_code = error.exit_code();
        return Err(CliFailure::categorized(ErrorKind::Environment, error, exit_code));
    }
    let timing_start = std::time::Instant::now();
    bald_bumpalloc::configure_one_shot_process();
    // mold's run mode is refused by name before response expansion, so its
    // command is never read as link options.
    let arguments = bald_response::Arguments::load_with_raw_first(|first| {
        anyhow::ensure!(
            !matches!(first, Some("-run" | "--run")),
            "-run is not supported: select bald with the compiler's --ld-path=, or -B<dir> naming a directory whose ld is a link to bald"
        );
        Ok(())
    })?;
    let isolated = arguments.isolated();
    if let Some(maximum) = isolated.and_then(|request| request.maximum) {
        bald_execution::set_process_maximum(maximum);
    }
    let argv: Vec<&str> = arguments.iter().collect();
    if isolated.is_none()
        && let Some(result) = bald_lto_index::maybe_run_worker(&argv)
    {
        if let Err(error) = result {
            eprintln!("bald: ThinLTO index backend: {error:#}");
            std::process::exit(1);
        }
        std::process::exit(0);
    }

    use bald_env::isolated::Target;
    if isolated.map_or_else(
        || bald_driver_options::scan::is_wasm_invocation(&argv, arguments.program()),
        |request| request.target == Target::Wasm,
    ) {
        bald_memory_advice::process_heap::advise();
        bald_bumpalloc::prefer_huge_pages();
        let wasm = wasm.ok_or_else(|| {
            CliFailure::categorized(
                ErrorKind::InvalidInvocation,
                anyhow::anyhow!("use bald-wasm to link WebAssembly inputs"),
                1,
            )
        })?;
        wasm(&argv).map_err(|error| {
            CliFailure::categorized(ErrorKind::InvalidInvocation, error, 1)
                .with_color(bald_args_diagnostics::color_with_operands(&argv, bald_args_spelling::wasm::separate_value))
        })?;
        return Ok(Completion::default());
    }
    // Unlink this process's working files if it is interrupted. Installed
    // before the link forks: its child inherits it.
    bald_output_stage::cleanup::remove_working_files_on_interrupt();
    let invocation = Invocation::one_shot_process(timing_start)
        .with_program(arguments.program())
        .with_target(isolated.map(|request| request.target));
    let result = link(&argv, invocation);
    // An interrupted worker may still be unlinking staged outputs. Do not
    // report completion or discard its cleanup paths before it terminates us.
    bald_output_stage::cleanup::wait_for_active_interrupt();
    result
}
