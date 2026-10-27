use bald_input_origin::Origin;
use bald_script_file_match::FilePattern;
use bald_script_sections::{Command, InputSpec, InputSpecId, Sections};
use bald_script_sort_kind::{FileSort, SortKind};
use bald_symbol_pattern::Pattern;

fn spec() -> InputSpec {
    InputSpec {
        rank: InputSpecId::from_u32(0),
        file: FilePattern::parse("*"),
        exclude: vec![],
        sections: vec![Pattern::parse(".text"), Pattern::parse(".data")],
        common: false,
        keep: false,
        sort: SortKind::None,
        pattern_sorts: vec![],
        sort_none: false,
        file_sort: FileSort::None,
        want_flags: 0,
        reject_flags: 0,
    }
}

fn sensitive(spec: InputSpec) -> bool {
    Sections::from_parsed(
        vec![Command::Discard(vec![spec])],
        vec![(false, SortKind::None, FileSort::None)],
        vec![],
        vec![],
        vec![],
        vec![],
    )
    .file_sensitive()
}

#[test]
fn section_groups_alone_do_not_require_file_matching() {
    let mut input = spec();
    input.file.scopes_mut().add_group(0, 2);
    assert_eq!(input.file.scopes().unwrap().group(1), 0);
    assert!(!sensitive(input));
}

#[test]
fn scoped_section_and_common_exclusions_remain_file_sensitive() {
    let mut input = spec();
    input.file.scopes_mut().add_group(0, 2);
    input
        .file
        .scopes_mut()
        .add_section(1, vec![FilePattern::parse("skip.o")]);
    assert!(input.matches("skip.o".into(), b".text", 0));
    assert!(!input.matches("skip.o".into(), b".data", 0));
    assert!(sensitive(input));

    let mut input = spec();
    input.add_common(vec![FilePattern::parse("skip.o")]);
    assert!(!input.matches_common_file("skip.o".into()));
    assert!(input.matches_common_file("take.o".into()));
    assert!(sensitive(input));
}

#[test]
fn literals_archives_lld_names_and_registrations_remain_sensitive() {
    for file in [
        FilePattern::parse("a.o"),
        FilePattern::parse("lib.a:*"),
        FilePattern::parse_bytes_for(b"*.o", true, false).unwrap(),
        {
            let mut any = FilePattern::parse("*");
            any.bind_registration(std::sync::Arc::from([]));
            any
        },
    ] {
        let mut input = spec();
        input.file = file;
        assert!(sensitive(input));
    }
}

#[test]
fn unrestricted_and_registered_matches_never_inspect_filename_parts() {
    // This origin cannot be split into archive/member names. Identity-only
    // matching must not inspect it, even with section-group metadata.
    let name = String::from("x");
    let source = Origin::default().with_archive_name_len(100).source(&name);
    let mut input = spec();
    input.file.scopes_mut().add_group(0, 2);
    assert!(input.matches(source, b".text", 0));
    input
        .file
        .bind_registration(std::sync::Arc::from([(name.as_ptr() as usize, name.len())]));
    assert!(input.matches(source, b".text", 0));
    let alias = name.clone();
    assert!(!input.matches(
        Origin::default().with_archive_name_len(100).source(&alias),
        b".text",
        0
    ));
    input.file.bind_registration(std::sync::Arc::from([]));
    assert!(!input.matches(source, b".text", 0));
}
