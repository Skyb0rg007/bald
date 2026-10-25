use bald_version_script::{ExportVersion, VersionScript};

#[test]
fn global_memo_preserves_readers_and_distinct_table_behavior() {
    let script = VersionScript::parse("V { global: a; local: *; };").unwrap();
    let globals = [0u8; 3];
    let node = Some(ExportVersion::Node(0));
    assert_eq!(script.classify_global(&globals, 0, b"a", false), node);
    // A previous reader must not remember its answer as a writer would.
    assert_eq!(script.classify_global(&globals, 0, b"b", true), None);
    assert_eq!(script.classify_global(&globals, 0, b"a", false), None);
    assert_eq!(script.classify_global(&globals, 1, b"b", true), None);
    assert_eq!(script.classify_global(&globals, 1, b"a", false), None);
    assert_eq!(script.classify_global(&[0u8; 2], 1, b"a", false), node);
}
