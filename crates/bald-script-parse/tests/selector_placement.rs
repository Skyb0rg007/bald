use bald_script_parse::parse_linking_for;

fn parse(body: &str, lld: bool) -> bool {
    parse_linking_for(
        &format!("SECTIONS {{ .chosen : {{ {body} }} }}"),
        None,
        false,
        lld,
    )
    .is_ok()
}

#[test]
fn flag_filters_are_external_to_section_pattern_lists() {
    for lld in [false, true] {
        for body in [
            "*(INPUT_SECTION_FLAGS(SHF_WRITE) .one .two)",
            "*(.one INPUT_SECTION_FLAGS(SHF_WRITE) .two)",
            "*(.one .two INPUT_SECTION_FLAGS(!SHF_WRITE))",
            "KEEP(*(INPUT_SECTION_FLAGS(SHF_ALLOC) .one))",
            "*(SORT_BY_NAME(INPUT_SECTION_FLAGS(SHF_ALLOC) .one))",
        ] {
            assert!(!parse(body, lld), "{body}, lld={lld}");
        }
        for body in [
            "INPUT_SECTION_FLAGS(SHF_ALLOC) *(.one .two)",
            "INPUT_SECTION_FLAGS(!SHF_WRITE) *(.one) *(.two)",
            "KEEP(INPUT_SECTION_FLAGS(SHF_ALLOC) *(SORT_BY_NAME(.one)))",
            "*(\"INPUT_SECTION_FLAGS\" .one)",
        ] {
            assert!(parse(body, lld), "{body}, lld={lld}");
        }
    }
}

#[test]
fn filename_sort_wrappers_are_gnu_only() {
    for wrapper in ["SORT", "SORT_BY_NAME", "SORT_NONE", "REVERSE"] {
        for file in ["a.o", "\"a.o\"", "*.o"] {
            let body = format!("{wrapper}({file})(.text)");
            assert!(parse(&body, false), "{body}");
            assert!(!parse(&body, true), "{body}");
        }
    }
    for lld in [false, true] {
        assert!(parse("*(SORT_BY_NAME(.text.*))", lld));
        assert!(parse("\"SORT_BY_NAME\"(.text)", lld));
    }
}
