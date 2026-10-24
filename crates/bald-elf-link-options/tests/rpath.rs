#[test]
fn runtime_paths_match_gnu_and_lld_at_colon_and_empty_boundaries() {
    // Expected strings captured from GNU ld 2.44 and LLD 23.1.1.
    for (paths, gnu, lld) in [
        (vec!["/foo", "/bar", "/foo"], "/foo:/bar", "/foo:/bar:/foo"),
        (vec!["/foo:/bar", "/foo"], "/foo:/bar", "/foo:/bar:/foo"),
        (
            vec!["/foo:/bar", "/bar:/baz"],
            "/foo:/bar:/bar:/baz",
            "/foo:/bar:/bar:/baz",
        ),
        (
            vec!["/foo", "/foo:/bar"],
            "/foo:/foo:/bar",
            "/foo:/foo:/bar",
        ),
        (vec!["/foo", ""], "/foo:", "/foo:"),
        (vec!["", "/foo"], ":/foo", ":/foo"),
        (vec!["/foo::", ""], "/foo::", "/foo:::"),
    ] {
        let paths: Vec<String> = paths.into_iter().map(str::to_owned).collect();
        assert_eq!(
            bald_elf_link_options::join_rpath(&paths, false).as_deref(),
            Some(gnu)
        );
        assert_eq!(
            bald_elf_link_options::join_rpath(&paths, true).as_deref(),
            Some(lld)
        );
    }
    assert_eq!(bald_elf_link_options::join_rpath(&[], false), None);
}
