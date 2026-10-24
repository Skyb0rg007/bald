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
            let name = if text.contains("C++") {
                b"_Z3apiv".as_slice()
            } else {
                b"api"
            };
            assert_eq!(script.overrides_archive_exclusion(name), lld, "{text}");
        }
        let script = VersionScript::parse_with("V1 { global: other; local: api; };", lld).unwrap();
        assert!(!script.overrides_archive_exclusion(b"api"));
        assert!(!script.overrides_archive_exclusion(b"unmatched"));
    }
}
