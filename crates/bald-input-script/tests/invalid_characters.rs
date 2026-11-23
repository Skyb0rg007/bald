use bald_input_script::parse_for;

#[test]
fn gnu_assumed_scripts_reject_lexical_invalids_that_explicit_scripts_warn_about() {
    for source in
        [b"NOCROSSREFS(.text/* boundary */, .other)".as_slice(), b"NOCROSSREFS_TO(.other .text/* boundary */)"]
    {
        let explicit = bald_script::parse_linking_bytes_for(source, None, false, false).unwrap();
        assert!(explicit.has_invalid_characters);
        assert_eq!(explicit.warnings.len(), 2);
        assert!(parse_for(source, None, false).unwrap().is_none());
        let lld = parse_for(source, None, true).unwrap().unwrap();
        assert!(!lld.has_invalid_characters);
    }
}

#[test]
fn well_formed_comments_and_quoted_names_remain_valid_assumed_scripts() {
    for lld in [false, true] {
        for source in [b"NOCROSSREFS(.text /* boundary */ .other)".as_slice(), b"NOCROSSREFS(\".text/*\" .other)"] {
            let script = parse_for(source, None, lld).unwrap().unwrap();
            assert!(!script.has_invalid_characters);
        }
        let load = |_: &std::path::Path| Ok(b"NOCROSSREFS(.text/* boundary */ .other)".to_vec());
        assert_eq!(parse_for(b"INCLUDE child.ld", Some(&load), lld).unwrap().is_some(), lld);
    }
}

#[test]
fn ordinary_memory_and_section_flag_warnings_remain_assumed_scripts() {
    for source in [
        b"SECTIONS { .probe : { BYTE(1) } >missing }".as_slice(),
        b"SECTIONS { .probe : { BYTE(1) } AT>missing }",
        b"SECTIONS { .probe : { INPUT_SECTION_FLAGS(SHF_UNKNOWN) *(.text) } }",
    ] {
        let explicit = bald_script::parse_linking_bytes_for(source, None, false, false).unwrap();
        assert!(!explicit.warnings.is_empty());
        assert!(!explicit.has_invalid_characters);
        let implicit = parse_for(source, None, false).unwrap().unwrap();
        assert!(!implicit.has_invalid_characters);
        assert_eq!(implicit.warnings, explicit.warnings);
    }
}

#[test]
fn skipped_invalid_filename_bytes_and_quoted_native_names_are_distinct() {
    let unquoted = b"INPUT(\xffignored.o)";
    let explicit = bald_script::parse_linking_bytes_for(unquoted, None, false, false).unwrap();
    assert!(explicit.invalid_filename_token);
    assert!(explicit.has_invalid_characters);
    assert!(!explicit.warnings.is_empty());
    assert!(parse_for(unquoted, None, false).unwrap().is_none());
    let quoted = b"INPUT(\"\xffignored.o\")";
    // Windows cannot name a file with the non-UTF-8 byte; Unix keeps it.
    if cfg!(windows) {
        assert!(parse_for(quoted, None, false).is_err());
        return;
    }
    let implicit = parse_for(quoted, None, false).unwrap().unwrap();
    assert!(!implicit.has_invalid_characters);
    assert!(!implicit.invalid_filename_token);
    assert!(implicit.warnings.is_empty());
}
