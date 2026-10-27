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
