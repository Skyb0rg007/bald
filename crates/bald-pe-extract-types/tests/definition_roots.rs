use bald_pe_definition::parse_module_definition;
use bald_pe_extract_types::explicit_local_export_target;

#[test]
fn definition_roots_preserve_delimiters_and_distinguish_forwarders() {
    for (entry, target) in [
        ("\"a,b\"=\"c=d\" @7", Some(b"c=d".as_slice())),
        ("\"a=b\"=\"c,d\"", Some(b"c,d".as_slice())),
        ("\"a.b,c\"", Some(b"a.b,c".as_slice())),
        ("\"a,b\"=other.foo", None),
        ("foo=bar @7", Some(b"bar".as_slice())),
    ] {
        let definition =
            parse_module_definition("roots.def", format!("EXPORTS\n{entry}\n").as_bytes(), false)
                .unwrap();
        assert_eq!(explicit_local_export_target(&definition.exports[0]), target);
    }
}
