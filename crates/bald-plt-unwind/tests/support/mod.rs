use bald_elf_types::{SHF_ALLOC, SHF_EXECINSTR, SHT_PROGBITS};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_types::PltSections;
use bald_output_section_bits::HostedInputs;

pub fn plt() -> PltSections {
    PltSections {
        lazy: None,
        code: OutputSectionId::from_u32(0),
        got: OutputSectionId::from_u32(0),
        relocations: OutputSectionId::from_u32(0),
        header_size: 16,
        entry_size: 16,
        ibt: false,
        header_ibt: false,
        pac: false,
        retpoline: false,
        thumb: false,
        tlsdesc: false,
    }
}

pub fn section(name: &[u8], addr: u64, size: u64) -> OutputSection {
    OutputSection {
        inputs: HostedInputs::NONE,
        ..bald_test_support_output_section::section(name, SHF_ALLOC | SHF_EXECINSTR, SHT_PROGBITS, size, 16, addr)
    }
}
