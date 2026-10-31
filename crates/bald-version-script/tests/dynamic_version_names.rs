use bald_version_script::DynamicList;

#[test]
fn lld_exact_and_glob_version_spellings() {
    for (pattern, expected) in [
        ("api", [false, true]),
        ("api@V1", [true, false]),
        ("api@@V2", [false, false]),
        ("api*", [true, false]),
        ("*V1", [true, false]),
        ("*V2", [false, false]),
    ] {
        let mut list = DynamicList::default();
        list.add_str_for(pattern, true).unwrap();
        assert_eq!(list.matches(b"api@V1", false), expected[0], "{pattern}");
        assert_eq!(list.matches(b"api@@V2", false), expected[1], "{pattern}");
    }
}

#[test]
fn executable_full_spelling_does_not_select_the_symver_node() {
    let script = bald_version_script::VersionScript::parse(
        "VE1 { global: api; }; VE2 { local: *; };",
    ).unwrap();
    assert!(script.classify_full(b"api@VE1").is_none());
    assert!(script.classify_full(b"api@@VE2").is_none());
    let script = bald_version_script::VersionScript::parse(
        "VE1 { global: api?*; }; VE2 { local: *; };",
    ).unwrap();
    assert!(script.classify_full(b"api@VE1").is_some());
    assert!(script.classify_full(b"api@@VE2").is_some());
}
