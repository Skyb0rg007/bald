// Use the same allocator as the universal linker.
#[global_allocator]
static GLOBAL: bald_bumpalloc::Bump = bald_bumpalloc::Bump;

pub fn run(replay: bool) {
    bald_args_spelling::program::set_cli_version(env!("CARGO_PKG_VERSION"));
    bald_bumpalloc::configure_one_shot_process();
    bald_bumpalloc::prefer_huge_pages();
    let mut color = false;
    let result = (|| -> anyhow::Result<()> {
        let args = bald_response::Arguments::load()?;
        if let Some(request) = args.isolated() {
            anyhow::ensure!(
                request.target == bald_env::isolated::Target::Wasm,
                "isolated linker does not support the requested output format"
            );
            if let Some(maximum) = request.maximum {
                bald_execution::set_process_maximum(maximum);
            }
        }
        #[cfg(target_os = "linux")]
        let mut arguments = Some(if replay {
            // SAFETY: the companion entry point owns the inherited private
            // descriptor; no Rust File has taken ownership before replay.
            let args = unsafe { bald_loader_host::replay(args)? };
            if bald_loader_host::replayed() {
                bald_subprocess::prefer_early_exit();
            }
            args
        } else {
            args
        });
        #[cfg(target_os = "linux")]
        let args = bald_loader_host::retain(&mut arguments);
        #[cfg(not(target_os = "linux"))]
        let _ = replay;
        let argv: Vec<_> = args.iter().collect();
        bald_wasm_frontend::run_one_shot(&argv).inspect_err(|_| {
            color = bald_args_diagnostics::color_with_operands(&argv, bald_args_spelling::wasm::separate_value);
        })?;
        Ok(bald_env::isolated::complete()?)
    })();
    if let Err(error) = result {
        let error = bald_error::categorize(bald_error_core::ErrorKind::InvalidInvocation, error);
        bald_error::report_as("bald-wasm", color, &error);
        std::process::exit(1);
    }
}
