use bald_wasm_args::parse;

#[test]
fn allowlist_trims_only_ascii_padding_including_vertical_tab() {
    let path = std::env::temp_dir().join(format!("bald-wasm-unicode-{}.txt", std::process::id()));
    let argument = format!("--allow-undefined-file={}", path.display());
    for symbol in [
        "imp",
        "\u{a0}imp",
        "imp\u{2003}",
        "\u{85}imp\u{85}",
        "i\u{a0}mp",
    ] {
        std::fs::write(&path, format!(" \t\u{b}\u{c}\r{symbol}\u{b}\u{c}\t \n")).unwrap();
        let opts = parse(&["-o", "test.wasm", &argument, "input.o"], false)
            .unwrap()
            .unwrap()
            .0;
        assert_eq!(opts.allowed_undefined.len(), 1);
        assert!(opts.allowed_undefined.contains(symbol), "{symbol:?}");
        if symbol != "imp" {
            assert!(!opts.allowed_undefined.contains("imp"));
        }
    }
    std::fs::remove_file(path).unwrap();
}
