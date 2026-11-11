use bald_version_script::VersionScript;

#[test]
fn lld_matching_exports_override_exclusion_but_gnu_and_local_patterns_do_not() {
    for lld in [false, true] {
        for text in [
            "V1 { global: api; local: *; };",
            "V1 { global: api*; local: *; };",
            "V1 { global: *; };",
            "V1 { global: extern \"C++\" { \"api()\"; }; local: *; };",
        ] {
            let script = VersionScript::parse_with(text, lld).unwrap();
            let name = if text.contains("C++") { b"_Z3apiv".as_slice() } else { b"api" };
            assert_eq!(script.overrides_archive_exclusion(name), lld, "{text}");
        }
        let unmatched = VersionScript::parse_with("V1 { global: other; };", lld).unwrap();
        assert!(!unmatched.overrides_archive_exclusion(b"api"));
        let script = VersionScript::parse_with("V1 { global: other; local: api; };", lld).unwrap();
        assert!(!script.overrides_archive_exclusion(b"api"));
        assert!(!script.overrides_archive_exclusion(b"unmatched"));
        for text in ["{ global: api; };", "{ global: api*; };", "{ global: *; };"] {
            let script = VersionScript::parse_with(text, lld).unwrap();
            assert_eq!(script.overrides_archive_exclusion(b"api"), lld, "anonymous export: {text}");
        }
    }
}

#[test]
fn symver_node_presence_does_not_override_archive_exclusion() {
    let hidden = VersionScript::parse_with("V1 { global: top; local: *; }; V2 {} V1;", true).unwrap();
    for name in [b"api@V1".as_slice(), b"api@@V2"] {
        assert!(!hidden.overrides_archive_exclusion(name));
    }
    let explicit = VersionScript::parse_with("V1 { global: api; local: *; }; V2 {} V1;", true).unwrap();
    assert!(explicit.overrides_archive_exclusion(b"api@@V2"));
}
