use super::Projection;
use bald_elf_types::{Arch, SHF_ALLOC, SHF_WRITE, SHT_INIT_ARRAY, SHT_NOBITS};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_script_types::{ScriptItem, ScriptSecPlan};
use bald_layout_section_init::empty_section;

fn image(gap: u64) -> (bald_script_sections::Sections, Vec<OutputSection>, ScriptSecPlan) {
    let script = bald_script_parse::parse_linking_for(
        "SECTIONS { .hooks : { . = ALIGN(64); } } INSERT AFTER .init_array;",
        None,
        false,
        false,
    )
    .unwrap()
    .sections
    .unwrap();
    let mut outputs = vec![
        empty_section(b".init_array", SHF_ALLOC | SHF_WRITE, SHT_INIT_ARRAY),
        empty_section(b".hooks", SHF_ALLOC | SHF_WRITE, SHT_NOBITS),
        empty_section(b".fini_array", SHF_ALLOC | SHF_WRITE, SHT_INIT_ARRAY),
    ];
    outputs[0].addr = 0x3d88;
    outputs[0].size = 8;
    outputs[0].align = 8;
    outputs[1].addr = 0x3d90;
    outputs[1].size = 0x30;
    outputs[1].script_command = std::num::NonZeroU32::new(1);
    outputs[2].addr = 0x3dc0 + gap;
    outputs[2].size = 8;
    outputs[2].align = 8;
    let plan = ScriptSecPlan {
        input_policy: 0,
        memory_eligible: true,
        zero_contents: false,
        address_sensitive: true,
        out_sec: OutputSectionId::from_u32(1),
        subalign: None,
        items: vec![ScriptItem::Align(64)],
        order_groups: Vec::new(),
    };
    (script, outputs, plan)
}

#[test]
fn aligned_body_converges_without_making_the_following_gap_section_contents() {
    // After replay, .hooks ends at the 64 boundary but the already placed
    // .fini_array starts eight bytes later. Losing those eight bytes during
    // backwards packing rotates the body through 56,48,...,0 bytes forever.
    let (script, mut outputs, plan) = image(8);
    let order = [OutputSectionId::from_u32(0), OutputSectionId::from_u32(1), OutputSectionId::from_u32(2)];
    let mut projection = Projection::new(&script, &[plan], &outputs, (4096, true, false, Arch::X86_64));
    for _ in 0..3 {
        projection.apply(&mut outputs, &order);
        // Inverse placement of .hooks and its preceding eight-byte array.
        let hook_start = outputs[2].addr - outputs[1].size;
        let array_start = hook_start - outputs[0].size;
        projection.restore(&mut outputs);
        let replayed_end = hook_start.next_multiple_of(64);
        let replayed_size = replayed_end - hook_start;
        assert_eq!((array_start, hook_start, replayed_end), (0x3d88, 0x3d90, 0x3dc0));
        assert_eq!(replayed_size, outputs[1].size);
        assert_eq!(outputs[2].addr - replayed_end, 8);
        assert_eq!((outputs[1].align, outputs[1].flags, outputs[1].sh_type), (1, SHF_ALLOC | SHF_WRITE, SHT_NOBITS));
    }
}

#[test]
fn a_page_gap_is_not_padding_from_the_body_align() {
    let (script, mut outputs, plan) = image(4096);
    let order = [OutputSectionId::from_u32(0), OutputSectionId::from_u32(1), OutputSectionId::from_u32(2)];
    let mut projection = Projection::new(&script, &[plan], &outputs, (4096, true, false, Arch::X86_64));
    projection.apply(&mut outputs, &order);
    assert_eq!(outputs[1].size, 0x30);
    projection.restore(&mut outputs);
    assert_eq!(outputs[1].size, 0x30);
}
