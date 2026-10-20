// Match the allocator already used by `bald --wasm`.
#[global_allocator]
static GLOBAL: bald_bumpalloc::Bump = bald_bumpalloc::Bump;

pub fn run(replay: bool) {
    bald_bumpalloc::configure_one_shot_process();
    bald_bumpalloc::prefer_huge_pages();
    let result = bald_response::Arguments::load()
        .map_err(anyhow::Error::from)
        .and_then(|args| {
            #[cfg(target_os = "linux")]
            let mut arguments = Some(if replay {
                // SAFETY: the companion entry point owns the inherited private
                // descriptor; no Rust File has taken ownership before replay.
                unsafe { bald_loader_host::replay(args)? }
            } else {
                args
            });
            #[cfg(target_os = "linux")]
            let args = bald_loader_host::retain(&mut arguments);
            #[cfg(not(target_os = "linux"))]
            let _ = replay;
            bald_wasm_frontend::run_one_shot(&args.iter().collect::<Vec<_>>())
        });
    if let Err(error) = result {
        eprintln!("bald-wasm: {error:#}");
        std::process::exit(1);
    }
}
