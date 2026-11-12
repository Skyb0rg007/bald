use bald_address_domains::{FileOffset, Lma};
use bald_elf_types::{SHF_ALLOC, SHF_TLS, SHF_WRITE, SHT_NOBITS, SHT_PROGBITS};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_segments::tls_file_size;

fn section(name: &[u8], address: u64, offset: u64, size: u64, tls: bool, nobits: bool) -> OutputSection {
    OutputSection {
        mbind_node: 0,
        name: name.into(),
        flags: SHF_ALLOC | SHF_WRITE | if tls { SHF_TLS } else { 0 },
        sh_type: if nobits { SHT_NOBITS } else { SHT_PROGBITS },
        script_command: None,
        align: 4,
        size,
        entsize: 0,
        addr: address,
        lma: Lma::at_vma(address),
        offset: FileOffset::new(offset),
        rank: 0,
        inputs: bald_output_section_bits::HostedInputs::ORDINARY,
        script_name_primary: false,
        backend_metadata: bald_output_section_bits::BackendMetadata::NONE,
        script_input_policy: bald_output_section_bits::ScriptInputPolicy::NONE,
    }
}

#[test]
fn tls_template_uses_file_extents_across_an_inserted_load_boundary() {
    let sections = [
        section(b".tdata", 0x20328, 0x328, 4, true, false),
        section(b".table", 0x3032c, 0x32c, 0x14, false, false),
        section(b".tbss", 0x30340, 0x340, 4, true, true),
        // It may overlap TBSS in memory, but it follows the template in script order.
        section(b".dynamic", 0x30340, 0x340, 0x90, false, false),
    ];
    let order = std::array::from_fn::<_, 4, _>(|i| OutputSectionId::from_usize_unchecked(i));
    assert_eq!(tls_file_size(&sections, &order, order[2], 0x20328, 0x30344, 0x328), 0x18);
}
