use std::ops::ControlFlow;

#[test]
fn lists_preserve_bytes_and_hash_exact_snapshots() {
    let directory = std::env::temp_dir().join(format!("bald-byte-lists-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let path = directory.join("names");
    let original = b" \t_foo\xc2\xa0 \t#comment\r\n\xff_bar\n\n#empty\n";
    let expected = vec![b"_foo\xc2\xa0".to_vec(), b"\xff_bar".to_vec()];
    for option in [
        "-exported_symbols_list",
        "-unexported_symbols_list",
        "-reexported_symbols_list",
        "-order_file",
    ] {
        std::fs::write(&path, original).unwrap();
        let parse = || {
            let ControlFlow::Continue(args) =
                bald_args::parse([option, path.to_str().unwrap(), "a.o"].into_iter()).unwrap()
            else {
                panic!("expected link arguments");
            };
            args
        };
        let first = parse();
        let names = match option {
            "-exported_symbols_list" => first.macho.exported_symbols.as_ref().unwrap(),
            "-unexported_symbols_list" => first.macho.unexported_symbols.as_ref().unwrap(),
            "-reexported_symbols_list" => first.macho.reexported_symbols.as_ref().unwrap(),
            "-order_file" => first.macho.order_file.as_ref().unwrap(),
            _ => unreachable!(),
        };
        assert_eq!(
            names.iter().map(|name| name.as_bytes()).collect::<Vec<_>>(),
            expected.iter().map(Vec::as_slice).collect::<Vec<_>>(),
            "{option}"
        );
        std::fs::write(&path, b"_foo\n").unwrap();
        let edited = parse();
        assert_ne!(first.elf.dynamic.aux_hash, edited.elf.dynamic.aux_hash);
        assert!(first.common.aux_files.contains(&path));
    }
    std::fs::remove_dir_all(directory).unwrap();
}
