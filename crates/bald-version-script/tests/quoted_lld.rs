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
fn quoted_wildcard_escapes_follow_lld_glob_compilation() {
    for (pattern, selected, rejected) in [
        (r"f\*", "f*", r"f\*"),
        (r"f\?o", "f?o", r"f\?o"),
        (r"f\[o]o", "f[o]o", "foo"),
        (r"f\oo*", "foo", r"f\oo"),
        (r"f\\oo*", r"f\oo", "foo"),
    ] {
        for local in [false, true] {
            let body = if local {
                format!("local: \"{pattern}\";")
            } else {
                format!("global: \"{pattern}\"; local: *;")
            };
            let script = VersionScript::parse_with(&format!("V {{ {body} }};"), true).unwrap();
            assert_eq!(script.classify(selected.as_bytes()).is_some(), !local);
            assert_eq!(script.classify(rejected.as_bytes()).is_some(), local);
            let gnu = VersionScript::parse_with(
                &format!("V {{ global: \"{pattern}\"; local: *; }};"),
                false,
            )
            .unwrap();
            assert!(gnu.classify(pattern.as_bytes()).is_some());
            assert_eq!(
                gnu.classify(selected.as_bytes()).is_some(),
                pattern == selected
            );
        }
    }
}

#[test]
fn escaped_quoted_wildcards_keep_glob_precedence() {
    for text in [
        r#"V1 { global: "f\*"; }; V2 { global: f*; };"#,
        r#"V1 { global: f*; }; V2 { global: "f\*"; };"#,
    ] {
        let script = VersionScript::parse_with(text, true).unwrap();
        assert_eq!(script.classify(b"f*"), Some(ExportVersion::Node(1)));
    }
}
#[test]
fn lld_node_and_dependency_quotes_are_identity_bytes() {
    for name in ["V1", "V one"] {
        let text = format!("\"{name}\" {{ global: foo; }}; V2 {{ global: bar; }} \"{name}\";");
        assert!(VersionScript::check_syntax(&text).is_ok());
        let script = VersionScript::parse_with(&text, true).unwrap();
        assert_eq!(
            script.nodes[0].name.as_ref().unwrap().as_slice(),
            format!("\"{name}\"").as_bytes()
        );
        assert_eq!(script.nodes[1].parents, [format!("\"{name}\"")]);
        assert_eq!(script.classify(b"foo"), Some(ExportVersion::Node(0)));
        assert_eq!(script.classify(b"bar"), Some(ExportVersion::Node(1)));
        assert_eq!(
            VersionScript::parse_with(&text, false).is_ok(),
            name == "V1"
        );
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
