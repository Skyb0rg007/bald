mod common;
use bald_pe_definition::parse_module_definition;

#[test]
fn quoted_delimiters_are_preserved_without_changing_ordinary_requests() {
    for gnu in [false, true] {
        for (entry, name, target, ordinal, data) in [
            ("\"a,b\"=foo @7 DATA", "a,b", "foo", Some(7), true),
            ("\"a=b\"=foo", "a=b", "foo", None, false),
            ("foo=\"a,b\"", "foo", "a,b", None, false),
            ("\"a,b\"", "a,b", "a,b", None, false),
            ("\"a=b\"=\"c=d\"", "a=b", "c=d", None, false),
        ] {
            let def =
                parse_module_definition("names.def", format!("EXPORTS\n{entry}\n").as_bytes(), gnu)
                    .unwrap();
            assert_eq!(
                (
                    def.exports[0].name.as_slice(),
                    def.exports[0].target.as_slice()
                ),
                (name.as_bytes(), target.as_bytes()),
                "{entry} GNU={gnu}"
            );
            assert_eq!(def.exports[0].ordinal, ordinal);
            assert_eq!(def.exports[0].data, data);
        }
        let ordinary =
            parse_module_definition("names.def", b"EXPORTS\nfoo=bar @7 DATA\n", gnu).unwrap();
        assert_eq!(common::specs(&ordinary.exports), ["foo=bar,@7,DATA"]);
    }
}
