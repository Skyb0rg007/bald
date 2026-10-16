//! One-shot process startup and cleanup shared by native linker executables.

use bald_error::ErrorKind;
use bald_native_types::{CliFailure, Completion, Invocation};

/// Configure the companion for a one-shot frontend linked with static glibc.
#[cfg(target_os = "linux")]
pub fn configure_static_loader_host() {
    bald_loader_host::configure("bald-dynamic");
}

/// A companion forced to use static glibc cannot safely load shared plugins.
/// Diagnose that build configuration before either plugin loader is entered.
#[cfg(target_os = "linux")]
pub fn configure_static_companion_guard() {
    bald_dynamic_library::library::set_process_loader_host(|| {
        anyhow::bail!(
            "bald-dynamic is statically linked; rebuild without globally forcing crt-static to load shared plugins"
        )
    });
}

pub type WasmLink = fn(&[&str]) -> anyhow::Result<()>;

pub fn main(
    link: impl Fn(&[&str], Invocation) -> Result<Completion, CliFailure>,
    wasm: Option<WasmLink>,
) {
    main_inner(link, wasm, false);
}

/// Companion entry point accepting an anonymous expanded-argument handoff.
pub fn main_dynamic(
    link: impl Fn(&[&str], Invocation) -> Result<Completion, CliFailure>,
    wasm: Option<WasmLink>,
) {
    main_inner(link, wasm, true);
}

fn main_inner(
    link: impl Fn(&[&str], Invocation) -> Result<Completion, CliFailure>,
    wasm: Option<WasmLink>,
    replay: bool,
) {
    let completion = match run(link, wasm, replay) {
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

fn run(
    link: impl Fn(&[&str], Invocation) -> Result<Completion, CliFailure>,
    wasm: Option<WasmLink>,
    replay: bool,
) -> Result<Completion, CliFailure> {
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
    #[cfg_attr(not(target_os = "linux"), expect(unused_mut))]
    let mut arguments = Some(bald_response::Arguments::load()?);
    #[cfg(target_os = "linux")]
    if replay {
        // SAFETY: this CLI entry point owns the inherited handoff descriptor;
        // no Rust File has been constructed from it before replay.
        arguments = Some(unsafe { bald_loader_host::replay(arguments.take().unwrap())? });
    }
    #[cfg(not(target_os = "linux"))]
    let _ = replay;
    #[cfg(target_os = "linux")]
    let arguments = bald_loader_host::retain(&mut arguments);
    #[cfg(not(target_os = "linux"))]
    let arguments = arguments.as_ref().unwrap();
    let argv: Vec<&str> = arguments.iter().collect();
    // mold's `bald -run COMMAND...`: does not return when it runs.
    bald_run_wrapper::exec_if_requested(argv.first().copied())
        .map_err(|error| CliFailure::categorized(ErrorKind::Environment, error, 1))?;
    let wasm_program_name = arguments.program().is_some_and(|program| {
        matches!(
            std::path::Path::new(program)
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
        let wasm = wasm.ok_or_else(|| {
            CliFailure::categorized(
                ErrorKind::InvalidInvocation,
                anyhow::anyhow!("use bald-wasm or bald --wasm to link WebAssembly inputs"),
                1,
            )
        })?;
        wasm(&argv)
            .map_err(|error| CliFailure::categorized(ErrorKind::InvalidInvocation, error, 1))?;
        return Ok(Completion::default());
    }
    bald_alloc_pages::system_heap::limit_native_arenas();
    // Unlink this process's working files if it is interrupted. Installed
    // before the link forks: its child inherits it.
    bald_output_stage::cleanup::remove_working_files_on_interrupt();
    link(
        &argv,
        Invocation::one_shot_process(timing_start).with_program(arguments.program()),
    )
}
