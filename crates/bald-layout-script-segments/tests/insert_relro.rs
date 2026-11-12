use bald_address_domains::{FileOffset, Lma};
use bald_elf_types::{SHF_ALLOC, SHF_WRITE, SHT_PROGBITS};
use bald_layout_merge_types::{OutputSection, OutputSectionId};

fn output(name: &[u8], addr: u64, size: u64, writable: bool) -> OutputSection {
    OutputSection {
        mbind_node: 0,
        name: name.into(),
        flags: SHF_ALLOC | if writable { SHF_WRITE } else { 0 },
        sh_type: SHT_PROGBITS,
        script_command: None,
        align: 8,
        size,
        entsize: 0,
        addr,
        lma: Lma::new(addr),
        offset: FileOffset::new(addr),
        rank: 0,
        inputs: bald_output_section_bits::HostedInputs::ORDINARY,
        script_name_primary: true,
        backend_metadata: bald_output_section_bits::BackendMetadata::NONE,
        script_input_policy: bald_output_section_bits::ScriptInputPolicy::NONE,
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
