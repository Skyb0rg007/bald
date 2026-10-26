use bald_script_parse::parse;

#[test]
fn posix_classes_in_section_descriptions() {
    let sections = parse("SECTIONS { .out : { *(.x[[:digit:]]) } }")
        .unwrap()
        .sections
        .unwrap();
    assert!(sections.place("file.o", b".x7", 0).is_some());
    assert!(sections.place("file.o", b".xy", 0).is_none());
}
#[test]
fn combined_posix_classes_in_section_descriptions() {
    let sections = parse("SECTIONS { .out : { *(.x[[:alpha:][:digit:]]) } }")
        .unwrap()
        .sections
        .unwrap();
    for name in [b".xy", b".x7"] {
        assert!(sections.place("file.o", name, 0).is_some());
    }
    assert!(sections.place("file.o", b".x_", 0).is_none());
}
#[test]
fn posix_class_colons_in_gnu_file_patterns_qualify_archives() {
    // GNU uses the first colon for archive:member qualification even inside
    // a quoted bracket expression; standalone filenames cannot match it.
    for pattern in ["file[[:digit:]].o", "\"file[[:digit:]].o\""] {
        let sections = parse(&format!("SECTIONS {{ .out : {{ {pattern}(.text) }} }}"))
            .unwrap()
            .sections
            .unwrap();
        assert!(sections.place("file7.o", b".text", 0).is_none());
        assert!(sections.place("filex.o", b".text", 0).is_none());
    }
    let sections = parse("SECTIONS { .out : { file[0-9].o(.text) } }")
        .unwrap()
        .sections
        .unwrap();
    assert!(sections.place("file7.o", b".text", 0).is_some());
    assert!(sections.place("filex.o", b".text", 0).is_none());
}
#[test]
fn colons_inside_section_classes_are_not_grammar() {
    let sections = parse("SECTIONS { .out : { *(.x[a:b]) } }")
        .unwrap()
        .sections
        .unwrap();
    assert!(sections.place("file.o", b".x:", 0).is_some());
    assert!(sections.place("file.o", b".xy", 0).is_none());
}

#[test]
fn long_unmatched_brackets_in_section_patterns() {
    let text = format!("SECTIONS {{ .out : {{ *(.x{}) }} }}", "[".repeat(262_144));
    assert!(parse(&text).is_ok());
}
