use bald_version_script::{ExportVersion, VersionScript};

#[test]
fn distinguish_unmatched_defaults_from_explicit_assignments() {
    for text in [
        "{ local: zzz; };",
        "{ global: main; };",
        "VX { global: main; };",
    ] {
        let script = VersionScript::parse(text).unwrap();
        assert!(script.classify(b"f").is_some());
        assert!(script.classify_explicit(b"f", false).is_none());
    }
    for text in ["{ global: f; };", "VX { global: f; };", "{ global: *; };"] {
        let script = VersionScript::parse(text).unwrap();
        assert!(matches!(
            script.classify_explicit(b"f", false),
            Some(ExportVersion::Node(_))
        ));
    }
}
