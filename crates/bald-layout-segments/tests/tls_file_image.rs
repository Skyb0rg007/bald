use bald_address_domains::{FileOffset, Lma};
use bald_elf_types::{SHF_ALLOC, SHF_TLS, SHF_WRITE, SHT_NOBITS, SHT_PROGBITS};
use bald_layout_merge_types::{OutputSection, OutputSectionId};

fn section(name: &[u8], addr: u64, offset: u64, size: u64, tls: bool, kind: u32) -> OutputSection {
    OutputSection {
        name: name.into(),
        flags: SHF_ALLOC | SHF_WRITE | if tls { SHF_TLS } else { 0 },
        sh_type: kind,
        size,
        addr,
        offset: FileOffset::new(offset),
        lma: Lma::at_vma(addr),
        align: 4,
        rank: 0,
        mbind_node: 0,
        script_command: None,
        entsize: 0,
        inputs: Default::default(),
        script_name_primary: true,
        backend_metadata: Default::default(),
        script_input_policy: Default::default(),
    }
}

#[test]
fn tls_file_image_excludes_virtual_load_gaps_and_sections_after_tbss() {
    for gap in [0, 0x10000, 0x20000] {
        let outputs = [
            section(b".tdata", 0x30000, 0x30000, 4, true, SHT_PROGBITS),
            section(b".table", 0x30004 + gap, 0x30004, 0x3c, false, SHT_PROGBITS),
            section(b".tbss", 0x30040 + gap, 0x40050, 4, true, SHT_NOBITS),
            section(b".data", 0x30040 + gap, 0x30040, 0x4000, false, SHT_PROGBITS),
        ];
        let order = [0, 1, 2, 3].map(OutputSectionId::from_u32);
        assert_eq!(
            bald_layout_segments::tls_file_size(&outputs, &order, order[2], 0x30000, 0x30044 + gap, 0x30000),
            0x40,
            "virtual gap {gap:#x} must not be copied from the TLS template"
        );
    }
}
