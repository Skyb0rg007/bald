use bald_script_parse::parse;

/// Which output section the script places a section of `file` in.
fn place(body: &str, file: &str, section: &[u8]) -> Option<String> {
    let script = format!("SECTIONS {{ .x : {{ {body} }} .y : {{ *(.text.* .data.rel.*) }} }}");
    let sections = parse(&script).unwrap().sections.unwrap();
    match sections.place(file, section, 0)? {
        bald_script_sections::Place::Into { name, .. } => {
            Some(String::from_utf8(name.to_vec()).unwrap())
        }
        bald_script_sections::Place::Discard => Some("/DISCARD/".into()),
    }
}

/// Inside a section list, EXCLUDE_FILE covers only the pattern after it,
/// as GNU ld reads it; before the file pattern it covers them all.
#[test]
fn exclude_file_covers_the_pattern_after_it() {
    for body in [
        "*(EXCLUDE_FILE(*aa.o) .text.* .data.rel.*)",
        "*(.data.rel.* EXCLUDE_FILE(*aa.o) .text.*)",
    ] {
        assert_eq!(
            place(body, "aa.o", b".text.f").as_deref(),
            Some(".y"),
            "{body}"
        );
        assert_eq!(
            place(body, "aa.o", b".data.rel.f").as_deref(),
            Some(".x"),
            "{body}"
        );
        assert_eq!(
            place(body, "b.o", b".text.f").as_deref(),
            Some(".x"),
            "{body}"
        );
    }
    let body = "EXCLUDE_FILE(*aa.o) *(.text.* .data.rel.*)";
    assert_eq!(place(body, "aa.o", b".text.f").as_deref(), Some(".y"));
    assert_eq!(place(body, "aa.o", b".data.rel.f").as_deref(), Some(".y"));
    assert_eq!(place(body, "b.o", b".data.rel.f").as_deref(), Some(".x"));
}

/// A scoped exclusion still marks the spec as naming files, so code
/// asking whether a script selects by file still sees it.
#[test]
fn scoped_exclusions_stay_listed() {
    let script = "SECTIONS { .x : { *(.a EXCLUDE_FILE(*aa.o) .b) } }";
    let sections = parse(script).unwrap().sections.unwrap();
    assert!(sections.file_sensitive());
    let bald_script_sections::Command::Output(output) = &sections.commands()[0] else {
        panic!("no output section");
    };
    let bald_script_sections::SecCommand::Input(spec) = &output.body[0] else {
        panic!("no input spec");
    };
    assert!(spec.exclude.is_empty());
    assert!(spec.file.scopes().is_some());
}

/// EXCLUDE_FILE may sit inside a sort keyword, before the pattern it
/// covers, as GNU ld's grammar allows; around a file pattern it excludes
/// files from the whole spec.
#[test]
fn exclude_file_inside_a_sort_keyword() {
    for body in [
        "*(SORT(EXCLUDE_FILE(*aa.o) .text.*))",
        "KEEP(*(SORT_BY_ALIGNMENT(EXCLUDE_FILE(*aa.o) .text.*)))",
        "*(SORT_BY_NAME(SORT_BY_ALIGNMENT(EXCLUDE_FILE(*aa.o) .text.*)))",
        "*(SORT_NONE(EXCLUDE_FILE(*aa.o) .text.*))",
        "*(.data.rel.* SORT(EXCLUDE_FILE(*aa.o) .text.*))",
        "SORT(EXCLUDE_FILE(*aa.o) *)(.text.*)",
    ] {
        assert_eq!(
            place(body, "aa.o", b".text.f").as_deref(),
            Some(".y"),
            "{body}"
        );
        assert_eq!(
            place(body, "b.o", b".text.f").as_deref(),
            Some(".x"),
            "{body}"
        );
    }
    assert_eq!(
        place(
            "*(.data.rel.* SORT(EXCLUDE_FILE(*aa.o) .text.*))",
            "aa.o",
            b".data.rel.f"
        )
        .as_deref(),
        Some(".x")
    );
    assert!(parse("SECTIONS { .x : { *(SORT(EXCLUDE_FILE(*aa.o))) } }").is_err());
}
