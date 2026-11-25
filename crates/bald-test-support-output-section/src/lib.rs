//! Output-section fixtures for crate-level tests and benchmarks.
use bald_address_domains::{FileOffset, Lma};
use bald_layout_merge_types::OutputSection;
use bald_output_section_bits::{BackendMetadata, HostedInputs, ScriptInputPolicy};

/// An ordinary script-named output section loaded at its address, at file
/// offset 0, with no entry size, rank or script command.
pub fn section(name: &[u8], flags: u64, sh_type: u32, size: u64, align: u64, addr: u64) -> OutputSection {
    OutputSection {
        mbind_node: 0,
        name: name.into(),
        flags,
        sh_type,
        size,
        align,
        addr,
        lma: Lma::at_vma(addr),
        offset: FileOffset::new(0),
        inputs: HostedInputs::ORDINARY,
        script_command: None,
        entsize: 0,
        rank: 0,
        script_name_primary: true,
        backend_metadata: BackendMetadata::NONE,
        script_input_policy: ScriptInputPolicy::NONE,
    }
}
