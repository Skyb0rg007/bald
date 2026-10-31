use bald_pe_definition::parse_module_definition;

#[test]
fn gnu_quoted_dotted_imports_and_forwarders() {
    for target in [
        "kernel32.\"Sleep\"",
        "kernel32 . \"Sleep\"",
        "\"kernel32\" . Sleep",
        "kernel32 . Sleep",
        "\"kernel32\".Sleep",
        "\"kernel32\".\"Sleep\"",
    ] {
        let text = format!("IMPORTS\n imp = {target}\nEXPORTS\n f = {target}\n");
        let parsed = parse_module_definition("quoted.def", text.as_bytes(), true).unwrap();
        assert_eq!(parsed.imports[0].module, "kernel32.dll");
        assert_eq!(
            parsed.imports[0].name.as_ref().map(|name| name.as_slice()),
            Some(b"Sleep".as_slice())
        );
        assert_eq!(parsed.exports[0].target, "kernel32.Sleep");
        assert!(parsed.exports[0].forwarder);
    }
    let parsed =
        parse_module_definition("spaces.def", b"IMPORTS imp = \"my lib\".bar\n", true).unwrap();
    assert_eq!(parsed.imports[0].module, "my lib.dll");
}
