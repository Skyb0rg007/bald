use bald_version_script::{ExportVersion, VersionScript};

#[test]
fn lld_specific_wildcards_follow_node_order_and_exact_matches_win() {
    for (text, gnu, lld) in [
        ("V1 { global: foo*; }; V2 { local: f*; };", Some(0), None),
        ("V1 { local: f*; }; V2 { global: foo*; };", Some(1), Some(1)),
        ("V1 { global: foo*; local: f*; };", Some(0), Some(0)),
        ("V1 { global: foo*; }; V2 { local: *; };", Some(0), Some(0)),
        ("V1 { global: foo; }; V2 { local: f*; };", Some(0), Some(0)),
        ("V1 { global: foo*; }; V2 { local: foo; };", None, None),
    ] {
        let mut script = VersionScript::parse(text).unwrap();
        assert_eq!(
            script.classify(b"foo"),
            gnu.map(ExportVersion::Node),
            "{text}"
        );
        script.lld = true;
        assert_eq!(
            script.classify(b"foo"),
            lld.map(ExportVersion::Node),
            "{text}"
        );
    }
}

#[test]
fn lld_cpp_wildcards_use_the_same_precedence() {
    let mut script = VersionScript::parse(
        "V1 { global: extern \"C++\" { f*; }; }; V2 { local: extern \"C++\" { foo*; }; };",
    )
    .unwrap();
    assert_eq!(script.classify(b"_Z3foov"), Some(ExportVersion::Node(0)));
    script.lld = true;
    assert_eq!(script.classify(b"_Z3foov"), None);
}
