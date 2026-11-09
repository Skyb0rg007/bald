use bald_elf_types::{SHF_ALLOC, SHT_RELA};
use bald_layout_bin_names::SyntheticNotes;
use bald_layout_script_types::{OutSecs, ScriptItem};

#[test]
fn gnu_discard_of_the_output_pool_name_keeps_its_unmatched_input_payload() {
    let script = bald_script_parse::parse_linking_for(
        "SECTIONS { /DISCARD/ : { *(.rela.dyn) } .rela.dyn : { *(.rela.data*) } }",
        None,
        false,
        false,
    )
    .unwrap()
    .sections
    .unwrap();
    let mut sections = OutSecs::default();
    let pool = sections.add_unique(b".rela.dyn", SHF_ALLOC, SHT_RELA);
    sections.secs[pool].size = 48;
    sections.secs[pool].set_generated_alignment(8);
    let plans = bald_layout_bin_script::apply_script_order(
        &script,
        &mut sections,
        &[],
        4096,
        &[],
        &[],
        (false, false, SyntheticNotes::default()),
    )
    .unwrap();
    assert!(plans.iter().any(|plan| {
        plan.items.iter().any(|item| matches!(item, ScriptItem::Synthetic { name } if *name==b".rela.dyn"))
    }));
}
