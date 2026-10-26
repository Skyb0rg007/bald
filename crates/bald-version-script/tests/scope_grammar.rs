use bald_version_script::VersionScript;

#[test]
fn scope_contents_order_and_separators_follow_the_frontend() {
    for (body, gnu, lld) in [
        ("", true, true),
        ("plain;", true, true),
        ("global: plain; local: decoy;", true, true),
        ("global: ;", false, false),
        ("local: ;", false, false),
        (";", false, false),
        ("plain;;", false, false),
        ("global: plain;;", false, false),
        ("global: plain; local: ;", false, false),
        ("global:", false, true),
        ("local:", false, true),
        ("global: plain; local:", false, true),
        ("global: plain; global: decoy;", false, true),
        ("local: plain; global: decoy;", false, true),
        ("global: plain; local: decoy; global: other;", false, true),
        ("plain; global: decoy;", false, true),
        ("plain; local: decoy;", false, true),
        ("global: local: decoy;", false, true),
        ("extern \"C++\" {};", false, true),
        ("global: extern \"C++\" {;};", false, true),
        ("global: extern \"C++\" {plain;;};", false, true),
        ("global: extern \"C++\" {plain};", true, true),
        ("global: extern \"C++\" {plain;};", true, true),
    ] {
        for named in [false, true] {
            let text = format!("{} {{ {body} }};", if named { "V1" } else { "" });
            for (is_lld, expected) in [(false, gnu), (true, lld)] {
                assert_eq!(
                    VersionScript::parse_with(&text, is_lld).is_ok(),
                    expected,
                    "lld={is_lld} {text}"
                );
            }
        }
    }
}

#[test]
fn lld_extern_semicolon_is_a_required_literal_symbol_pattern() {
    for body in [";", "\"foo()\";;"] {
        let text = format!("V1 {{ global: extern \"C++\" {{ {body} }}; }};");
        let script = VersionScript::parse_with(&text, true).unwrap();
        assert!(
            script.nodes[0]
                .patterns(true, false)
                .iter()
                .any(|pattern| pattern.exact_name() == Some(b";".as_slice()))
        );
        assert!(VersionScript::parse_with(&text, false).is_err());
    }
}
