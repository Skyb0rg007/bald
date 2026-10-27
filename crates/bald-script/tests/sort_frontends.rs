use bald_script::{parse_linking_bytes_for, parse_linking_for};
use bald_script_sections::InputSpecId;
use bald_script_sort_kind::{SectionOrder, SortKind};

fn sort(expression: &str, lld: bool) -> bald_script_types::Script {
    parse_linking_for(
        &format!("SECTIONS {{ .t : {{ *({expression}) }} }}"),
        None,
        false,
        lld,
    )
    .unwrap()
}

#[test]
fn nested_sort_grammar_is_frontend_specific() {
    for valid in [
        "SORT_BY_NAME(SORT_BY_NAME(REVERSE(.t)))",
        "SORT_BY_NAME(SORT_BY_ALIGNMENT(REVERSE(.t)))",
        "SORT_BY_ALIGNMENT(SORT_BY_NAME(REVERSE(.t)))",
        "SORT_BY_ALIGNMENT(SORT_BY_ALIGNMENT(REVERSE(.t)))",
    ] {
        sort(valid, false);
        assert!(
            parse_linking_for(
                &format!("SECTIONS {{ .t : {{ *({valid}) }} }}"),
                None,
                false,
                true
            )
            .is_err()
        );
    }
    for invalid in [
        "SORT_NONE(SORT_BY_NAME(.t))",
        "SORT_NONE(SORT_NONE(.t))",
        "REVERSE(SORT_BY_ALIGNMENT(.t))",
        "SORT_BY_NAME(SORT_BY_INIT_PRIORITY(.t))",
        "SORT_BY_INIT_PRIORITY(SORT_BY_NAME(.t))",
    ] {
        assert!(
            parse_linking_for(
                &format!("SECTIONS {{ .t : {{ *({invalid}) }} }}"),
                None,
                false,
                false
            )
            .is_err()
        );
        sort(invalid, true);
    }
    let sections = sort("SORT_BY_NAME(REVERSE(.t))", true).sections.unwrap();
    assert_eq!(
        sections.sort_kind(InputSpecId::from_u32(0)),
        SortKind::Lld {
            outer: SectionOrder::Name,
            inner: Some(SectionOrder::Reverse)
        }
    );
}

#[test]
fn input_flags_must_precede_the_file_selector() {
    for lld in [false, true] {
        for body in [
            "*(INPUT_SECTION_FLAGS(SHF_WRITE) .a)",
            "*(.a INPUT_SECTION_FLAGS(!SHF_WRITE) .b)",
            "*(.a INPUT_SECTION_FLAGS(SHF_WRITE))",
            "KEEP(*(.a INPUT_SECTION_FLAGS(SHF_WRITE)))",
        ] {
            let script = format!("SECTIONS {{ .t : {{ {body} }} }}");
            assert!(
                parse_linking_bytes_for(script.as_bytes(), None, false, lld).is_err(),
                "{script}"
            );
        }
        for body in [
            "INPUT_SECTION_FLAGS(SHF_WRITE) *(.a .b)",
            "KEEP(INPUT_SECTION_FLAGS(SHF_WRITE) *(.a))",
        ] {
            let script = format!("SECTIONS {{ .t : {{ {body} }} }}");
            parse_linking_for(&script, None, false, lld).unwrap();
        }
    }
}
