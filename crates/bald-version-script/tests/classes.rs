use bald_version_script::{DynamicList, ExportVersion, VersionScript};

#[test]
fn posix_classes_in_version_scripts() {
    let script = VersionScript::parse("V { global: foo[[:digit:]]; local: *; };").unwrap();
    assert_eq!(script.classify(b"foo7"), Some(ExportVersion::Node(0)));
    assert_eq!(script.classify(b"foox"), None);
}
#[test]
fn negated_posix_classes_in_version_scripts() {
    let script = VersionScript::parse("V { global: foo[![:digit:]]; local: *; };").unwrap();
    assert_eq!(script.classify(b"foox"), Some(ExportVersion::Node(0)));
    assert_eq!(script.classify(b"foo7"), None);
}
#[test]
fn combined_posix_classes_in_version_scripts() {
    let script = VersionScript::parse("V { global: foo[[:alpha:][:digit:]]; local: *; };").unwrap();
    for name in [b"foox", b"foo7"] {
        assert_eq!(script.classify(name), Some(ExportVersion::Node(0)));
    }
    assert_eq!(script.classify(b"foo_"), None);
}
#[test]
fn posix_classes_in_dynamic_lists() {
    let patterns = DynamicList::parse_file("{ foo[[:digit:]]; };").unwrap();
    assert!(patterns.iter().any(|p| p.matches(b"foo7")));
    assert!(!patterns.iter().any(|p| p.matches(b"foox")));
}

#[test]
fn long_unmatched_brackets_in_version_patterns() {
    let text = format!("V {{ global: {}; local: *; }};", "[".repeat(262_144));
    assert!(VersionScript::parse(&text).is_ok());
}
