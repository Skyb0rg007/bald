use bald_address_domains::FileOffset;
use bald_elf_types::{SHF_ALLOC, SHT_RELA};
use bald_layout_dynamic_inputs::{Group, Groups, Source};
use bald_layout_script_types::OutSecs;

#[test]
fn combined_relative_prefix_uses_the_architecture_stride_without_header_entsize() {
    let mut sections = OutSecs::default();
    let pool = sections.add_unique(b".rela.dyn", SHF_ALLOC, SHT_RELA);
    let claimed = sections.add_unique(b".rela.dyn", SHF_ALLOC, SHT_RELA);
    sections.secs[pool].addr = 0x100;
    sections.secs[pool].offset = FileOffset::new(0x100);
    sections.secs[pool].size = 24;
    sections.secs[claimed].addr = 0x118;
    sections.secs[claimed].offset = FileOffset::new(0x118);
    sections.secs[claimed].size = 24;
    assert_eq!(sections.secs[pool].entsize, 0);
    let groups = Groups {
        pool,
        original_count: 2,
        original_relative: 2,
        groups: vec![Group { source: Source::Got, section: Some(claimed), count: 1, relative: 1 }],
    };
    assert_eq!(bald_layout_dyn_claims::write::relative_prefix(&groups, &sections.secs, 1, true, 24), 2);
    sections.secs[claimed].addr += 8;
    assert_eq!(bald_layout_dyn_claims::write::relative_prefix(&groups, &sections.secs, 1, true, 24), 1);
}
