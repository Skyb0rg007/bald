use bald_args_pe_values::subsystem;

#[test]
fn empty_subsystem_version_preserves_default() {
    for name in ["console", "windows", "default", "native"] {
        assert_eq!(
            subsystem(&format!("{name},")).unwrap(),
            subsystem(name).unwrap()
        );
    }
    assert_eq!(subsystem("windows,6.1").unwrap().1, Some((6, 1)));
    for value in ["windows,,", "windows,bad", "unknown,"] {
        assert!(subsystem(value).is_err());
    }
}
