fn main() {
    let result = bald_response::Arguments::load()
        .map_err(anyhow::Error::from)
        .and_then(|args| bald_wasm::run(&args.iter().collect::<Vec<_>>()));
    if let Err(error) = result {
        eprintln!("bald-wasm: {error:#}");
        std::process::exit(1);
    }
}
