use bald_version_script::{ExportVersion, VersionScript};

#[test]
fn ordinary_quoted_patterns_follow_the_frontend() {
    for pattern in ["f*", "f?o", "[f]oo"] {
        for lld in [false, true] {
            let script = VersionScript::parse_with(
                &format!("V {{ global: \"{pattern}\"; local: *; }};"),
                lld,
            )
            .unwrap();
            assert_eq!(
                script.classify(b"foo").is_some(),
                lld,
                "{pattern}, lld={lld}"
            );
            let local = VersionScript::parse_with(
                &format!("V {{ global: *; local: \"{pattern}\"; }};"),
                lld,
            )
            .unwrap();
            assert_eq!(local.classify(b"foo").is_none(), lld);
        }
    }
}
#[test]
fn lld_node_and_dependency_quotes_are_identity_bytes() {
    for name in ["V1", "V one"] {
        let text = format!("\"{name}\" {{ global: foo; }}; V2 {{ global: bar; }} \"{name}\";");
        assert!(VersionScript::check_syntax(&text).is_ok());
        let script = VersionScript::parse_with(&text, true).unwrap();
        assert_eq!(
            script.nodes[0].name.as_deref(),
            Some(format!("\"{name}\"").as_str())
        );
        assert_eq!(script.nodes[1].parents, [format!("\"{name}\"")]);
        assert_eq!(script.classify(b"foo"), Some(ExportVersion::Node(0)));
        assert_eq!(script.classify(b"bar"), Some(ExportVersion::Node(1)));
        assert!(VersionScript::parse_with(&text, false).is_err());
    }
}

#[test]
fn extern_and_dynamic_list_quoted_patterns_stay_literal() {
    for lld in [false, true] {
        let script =
            VersionScript::parse_with(r#"V { global: extern "C" { "f*"; }; local: *; };"#, lld)
                .unwrap();
        assert_eq!(script.classify(b"foo"), None);
        assert!(script.classify(b"f*").is_some());
    }
    let mut list = bald_version_script::DynamicList::default();
    list.add_file(r#"{ "f*"; };"#).unwrap();
    // The existing API has no frontend selector; parse_file keeps exact tokens.
    let patterns = bald_version_script::DynamicList::parse_file(r#"{ "f*"; };"#).unwrap();
    assert!(!patterns[0].matches(b"foo"));
    assert!(patterns[0].matches(b"f*"));
}
