use bald_input_script::parse_for;

#[test]
fn gnu_assumed_scripts_reject_lexical_invalids_that_explicit_scripts_warn_about() {
    for source in [
        b"NOCROSSREFS(.text/* boundary */, .other)".as_slice(),
        b"NOCROSSREFS_TO(.other .text/* boundary */)",
    ] {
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
        for source in [
            b"NOCROSSREFS(.text /* boundary */ .other)".as_slice(),
            b"NOCROSSREFS(\".text/*\" .other)",
        ] {
            let script = parse_for(source, None, lld).unwrap().unwrap();
            assert!(!script.has_invalid_characters);
        }
        let load = |_: &std::path::Path| Ok(b"NOCROSSREFS(.text/* boundary */ .other)".to_vec());
        assert_eq!(
            parse_for(b"INCLUDE child.ld", Some(&load), lld)
                .unwrap()
                .is_some(),
            lld
        );
    }
}
