// Match the allocator already used by `bald --wasm`.
#[global_allocator]
static GLOBAL: bald_bumpalloc::Bump = bald_bumpalloc::Bump;

fn main() {
    bald_bumpalloc::configure_one_shot_process();
    bald_bumpalloc::prefer_huge_pages();
    let result = bald_response::Arguments::load()
        .map_err(anyhow::Error::from)
        .and_then(|args| bald_wasm::run_one_shot(&args.iter().collect::<Vec<_>>()));
    if let Err(error) = result {
        eprintln!("bald-wasm: {error:#}");
        std::process::exit(1);
    }
}
