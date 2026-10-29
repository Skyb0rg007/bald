use bald_symbol_pattern::Pattern;

#[test]
fn llvm_selector_escapes_do_not_change_version_script_literals() {
    let expression = br".t.\a";
    let selector = Pattern::parse_section_bytes(expression, true).unwrap();
    assert!(selector.matches(b".t.a"));
    assert!(!selector.matches(expression));
    let version = Pattern::parse_bytes(expression, true).unwrap();
    assert!(version.matches(expression));
    assert!(!version.matches(b".t.a"));
    let gnu = Pattern::parse_section_bytes(expression, false).unwrap();
    assert!(gnu.matches(expression));
    assert!(!gnu.matches(b".t.a"));
    assert!(Pattern::parse_section_bytes(b"trailing\\", true).is_err());
    let native = Pattern::parse_section_bytes(b".\xff\\a", true).unwrap();
    assert!(native.matches(b".\xffa"));
    assert!(!native.matches(b".\xff\\a"));
}
