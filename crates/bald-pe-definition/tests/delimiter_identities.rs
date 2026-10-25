use bald_pe_definition::parse_module_definition;

#[test]
fn quoted_delimiters_are_preserved_without_changing_ordinary_requests() {
    for gnu in [false, true] {
        for (entry, name, target, options) in [
            ("\"a,b\"=foo @7 DATA", "a,b", "foo", "x=x,@7,DATA"),
            ("\"a=b\"=foo", "a=b", "foo", "x=x"),
            ("foo=\"a,b\"", "foo", "a,b", "x=x"),
            ("\"a,b\"", "a,b", "a,b", "x"),
            ("\"a=b\"=\"c=d\"", "a=b", "c=d", "x=x"),
        ] {
            let def =
                parse_module_definition("names.def", format!("EXPORTS\n{entry}\n").as_bytes(), gnu)
                    .unwrap();
            assert_eq!(
                def.exports,
                [format!("\0{name}\0{target}\0{options}\0\0\0")],
                "{entry} GNU={gnu}"
            );
        }
        let ordinary =
            parse_module_definition("names.def", b"EXPORTS\nfoo=bar @7 DATA\n", gnu).unwrap();
        assert_eq!(ordinary.exports, ["foo=bar,@7,DATA"]);
    }
}
