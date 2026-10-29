use bald_script_parse::parse_linking_for;

#[test]
fn provider_names_obey_each_frontends_script_lexer() {
    for wrapper in ["PROVIDE", "PROVIDE_HIDDEN", "HIDDEN"] {
        for body in [
            "provided=42",
            "provided= 42",
            "provided =42",
            "provided = 42",
        ] {
            let source = format!("{wrapper}({body});");
            assert_eq!(
                parse_linking_for(&source, None, false, false).is_ok(),
                body.contains(" ="),
                "GNU: {source}"
            );
            assert!(
                parse_linking_for(&source, None, false, true).is_ok(),
                "LLD: {source}"
            );
        }
    }
}
