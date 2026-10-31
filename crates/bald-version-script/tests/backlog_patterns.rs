use bald_version_script::{DynamicList, ExportVersion, VersionScript};
#[test]
fn gnu_ignored_bytes_end_words() {
    for byte in [
        "~", "%", "&", "|", "+", "=", "<", ">", "(", ")", "@", "'", "`", "/",
    ] {
        let script =
            VersionScript::parse(&format!("V {{ global: foo{byte}; local: bar{byte}; }};"))
                .unwrap();
        assert_eq!(
            script.classify(b"foo"),
            Some(ExportVersion::Node(0)),
            "{byte}"
        );
        assert_eq!(script.classify(b"bar"), None, "{byte}");
    }
}
#[test]
fn anonymous_exact_patterns_precede_named_nodes() {
    let mut script = VersionScript::parse_with("V { global: foo; };", true).unwrap();
    script.append_text("{ global: foo; };").unwrap();
    assert_eq!(script.classify(b"foo"), Some(ExportVersion::Node(1)));
}
#[test]
fn command_patterns_normalize_collating_elements() {
    for pattern in ["f[[.o.]]o", "f[[=o=]]o", "f[[.*.]]o"] {
        let mut list = DynamicList::default();
        list.add_str_for(pattern, false).unwrap();
        assert!(list.matches(
            if pattern.contains(".*.") {
                b"f*o"
            } else {
                b"foo"
            },
            false
        ));
    }
}

#[test]
fn section_patterns_preserve_bytes_without_script_lexing() {
    let mut script = VersionScript::default();
    script
        .append_export_patterns(b"V", vec![b"name with space*".to_vec(), b"a;b".to_vec()])
        .unwrap();
    assert_eq!(
        script.classify(b"name with spaces"),
        Some(ExportVersion::Node(0))
    );
    assert_eq!(script.classify(b"a;b"), Some(ExportVersion::Node(0)));
    assert_eq!(script.classify(b"a"), None);
}
