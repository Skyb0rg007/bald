use bald_script_sections::{Command, InputSpecId, SecCommand};
use bald_script_sort_kind::SortKind;

/// `--sort-section` sorts an unsorted description, but not one whose
/// section patterns sit inside an explicit `SORT_NONE`; one that only
/// leaves its files unsorted still sorts, as GNU ld does.
#[test]
fn explicit_sort_none_survives_sort_section() {
    let mut sections = bald_script_parse::parse(
        "SECTIONS { .text : { *(.text) *(SORT_NONE(.foo.*)) SORT_NONE(*)(.bar.*) } }",
    )
    .unwrap()
    .sections
    .unwrap();
    bald_script_sort_section::apply(&mut sections, false);
    let kind = |rank| sections.sort_kind(InputSpecId::from_u32(rank));
    assert_eq!(kind(0), SortKind::ByName);
    assert_eq!(kind(1), SortKind::None);
    assert_eq!(kind(2), SortKind::ByName);
}

#[test]
fn mixed_sort_none_patterns_stay_unsorted_in_both_frontends() {
    for lld in [false, true] {
        let mut sections = bald_script_parse::parse(
            "SECTIONS { .out : { *(SORT_NONE(.item.z) SORT_BY_NAME(.item.*)) } }",
        )
        .unwrap()
        .sections
        .unwrap();
        sections.lld = lld;
        bald_script_sort_section::apply(&mut sections, true);
        let Command::Output(output) = &sections.commands()[0] else {
            panic!("output");
        };
        let SecCommand::Input(spec) = &output.body[0] else {
            panic!("input");
        };
        // GNU's update_wild_statements leaves by_none alone; wild_sort then
        // appends such sections at the tree's right end (checked against
        // GNU ld 2.44 with --sort-section=alignment).
        assert_eq!(spec.pattern_sorts[0].0, SortKind::None);
        assert_eq!(spec.pattern_sorts[1].0, SortKind::ByNameThenAlignment);
    }
}

#[test]
fn gnu_alignment_reverse_preserves_reverse_when_default_adds_name() {
    for expression in [
        "SORT_BY_ALIGNMENT(REVERSE(.item.*))",
        "SORT_BY_ALIGNMENT(SORT_BY_ALIGNMENT(REVERSE(.item.*)))",
    ] {
        for by_alignment in [false, true] {
            let mut sections =
                bald_script_parse::parse(&format!("SECTIONS {{ .out : {{ *({expression}) }} }}"))
                    .unwrap()
                    .sections
                    .unwrap();
            bald_script_sort_section::apply(&mut sections, by_alignment);
            assert_eq!(
                sections.sort_kind(InputSpecId::from_u32(0)),
                if by_alignment {
                    SortKind::ByAlignmentWithReverse
                } else {
                    SortKind::ByAlignmentThenNameReverse
                }
            );
        }
    }
}
