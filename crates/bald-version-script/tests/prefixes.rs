use bald_version_script::{ExportVersion, VersionScript};

#[test]
fn filtered_lists_preserve_exact_and_last_wildcard_precedence() {
    let script = VersionScript::parse(
        "A { global: x*; abcdefghijklmnopqrstuvwxyz; local: hidden; };
         B { global: xy*; local: *; } A;",
    )
    .unwrap();
    assert_eq!(
        script.classify(b"abcdefghijklmnopqrstuvwxyz"),
        Some(ExportVersion::Node(0))
    );
    assert_eq!(script.classify(b"xy_value"), Some(ExportVersion::Node(1)));
    assert_eq!(script.classify(b"x_value"), Some(ExportVersion::Node(0)));
    assert_eq!(script.classify(b"hidden"), None);
    assert_eq!(script.classify(b"not_exported"), None);
    let script = script.with_default_version("DEFAULT");
    assert_eq!(script.classify(b"xy_value"), Some(ExportVersion::Node(2)));
    assert_eq!(script.classify(b"x_value"), Some(ExportVersion::Node(1)));
    assert_eq!(script.classify(b"not_exported"), None);
}
