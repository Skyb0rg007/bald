//! Initial empty output-section records.
#![forbid(unsafe_code)]

use bald_address_domains::FileOffset;
use bald_address_domains::Lma;
use bald_layout_merge_types::OutputSection;

#[inline]
pub fn empty_section(name: &[u8], flags: u64, sh_type: u32) -> OutputSection {
    OutputSection {
        name: name.into(),
        flags,
        sh_type,
        align: 1,
        size: 0,
        entsize: 0,
        addr: 0,
        lma: Lma::new(0),
        offset: FileOffset::new(0),
        rank: 0,
        inputs: bald_output_section_bits::HostedInputs::NONE,
        script_command: None,
        script_name_primary: true,
        backend_metadata: bald_output_section_bits::BackendMetadata::NONE,
        script_input_policy: bald_output_section_bits::ScriptInputPolicy::NONE,
    }
}

/// GNU orphan outputs retain allocation, exclusion and payload-kind identity.
#[inline(always)]
pub fn compatibility(flags: u64, sh_type: u32) -> u8 {
    use bald_elf_types::{SHF_ALLOC, SHF_EXCLUDE, SHT_NOBITS, SHT_NOTE};
    u8::from(sh_type == SHT_NOTE)
        | (u8::from(sh_type == SHT_NOBITS) << 1)
        | (u8::from(flags & SHF_ALLOC != 0) << 2)
        | (u8::from(flags & SHF_EXCLUDE != 0) << 3)
}
