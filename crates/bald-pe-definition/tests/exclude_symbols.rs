use bald_pe_definition::parse_module_definition;

#[test]
fn exclusion_blocks_preserve_names_and_stop_at_the_next_statement() {
    for input in [
        b"LIBRARY e.dll\nEXCLUDE_SYMBOLS\nsym2, sym4\nSTACKSIZE 4096\nEXPORTS explicit\n"
            .as_slice(),
        b"LIBRARY e.dll\nEXCLUDE_SYMBOLS sym2,sym4 STACKSIZE 4096 EXPORTS explicit\n",
    ] {
        let definition = parse_module_definition("test.def", input, true).unwrap();
        assert_eq!(
            definition.excluded_symbols,
            [b"sym2".to_vec(), b"sym4".to_vec()]
        );
        assert_eq!(definition.stack, Some((4096, None)));
        assert_eq!(definition.exports.len(), 1);
        assert!(parse_module_definition("test.def", input, false).is_err());
    }
}

#[test]
fn quoted_exclusions_keep_non_utf8_identities() {
    let definition =
        parse_module_definition("bytes.def", b"EXCLUDE_SYMBOLS '\xff'\n", true).unwrap();
    assert_eq!(definition.excluded_symbols, [vec![0xff]]);
}
