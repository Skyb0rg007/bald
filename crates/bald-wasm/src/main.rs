// Match the allocator already used by `bald --wasm`.
#[global_allocator]
static GLOBAL: bald_bumpalloc::Bump = bald_bumpalloc::Bump;

fn main() {
    let result = match bald_llvm_lto::maybe_run_worker() {
        Ok(true) => return,
        Ok(false) => {
            bald_bumpalloc::configure_one_shot_process();
            bald_bumpalloc::prefer_huge_pages();
            bald_response::Arguments::load()
                .map_err(anyhow::Error::from)
                .and_then(|args| bald_wasm::run_one_shot(&args.iter().collect::<Vec<_>>()))
        }
        Err(error) => Err(error),
    };
    if let Err(error) = result {
        eprintln!("bald-wasm: {error:#}");
        std::process::exit(1);
    }
}
