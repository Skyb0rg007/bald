use bald_script_sections::{InputSpecId, SortKind};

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
