use bald_address_domains::FileOffset;
use bald_elf_types::{SHF_ALLOC, SHF_TLS, SHF_WRITE, SHT_NOBITS, SHT_PROGBITS};
use bald_layout_merge_types::{OutputSection, OutputSectionId};

fn section(name: &[u8], addr: u64, offset: u64, size: u64, tls: bool, kind: u32) -> OutputSection {
    OutputSection {
        offset: FileOffset::new(offset),
        inputs: Default::default(),
        ..bald_test_support_output_section::section(
            name,
            SHF_ALLOC | SHF_WRITE | if tls { SHF_TLS } else { 0 },
            kind,
            size,
            4,
            addr,
        )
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
