use bald_address_domains::FileOffset;
use bald_elf_types::{SHF_ALLOC, SHF_WRITE, SHT_PROGBITS};
use bald_layout_merge_types::{OutputSection, OutputSectionId};

fn output(name: &[u8], addr: u64, size: u64, writable: bool) -> OutputSection {
    OutputSection {
        offset: FileOffset::new(addr),
        ..bald_test_support_output_section::section(
            name,
            SHF_ALLOC | if writable { SHF_WRITE } else { 0 },
            SHT_PROGBITS,
            size,
            8,
            addr,
        )
    }
}

#[test]
fn simple_insert_geometry_keeps_later_got_protected_without_covering_writable_tables() {
    let script = bald_script_parse::parse_linking_for(
        "SECTIONS { .rotable : { KEEP(*(.rotable)) } } INSERT BEFORE .dynamic;",
        None,
        false,
        true,
    )
    .unwrap()
    .sections
    .unwrap();
    let mut outputs = [
        output(b".data.rel.ro", 0x3000, 0x18, true),
        output(b".rotable", 0x4000, 4, false),
        output(b".dynamic", 0x5000, 0x1f0, true),
        output(b".got", 0x51f0, 0x28, true),
        output(b".got.plt", 0x6000, 0x28, true),
    ];
    let order: Vec<_> = (0..outputs.len()).map(OutputSectionId::from_usize_unchecked).collect();
    let bounds = bald_layout_script_segments::insert_relro(&outputs, &order, &script, false, 0x1000).unwrap();
    assert_eq!((bounds.start, bounds.content_end), (0x3000, 0x5218));
    outputs[1].flags |= SHF_WRITE;
    let bounds = bald_layout_script_segments::insert_relro(&outputs, &order, &script, false, 0x1000).unwrap();
    assert_eq!((bounds.start, bounds.content_end), (0x3000, 0x3018));
}
