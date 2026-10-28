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

/// The compatibility classes GNU ld keeps separate for same-named orphans.
#[inline(always)]
pub fn orphan_class_key(flags: u64, kind: u32) -> u8 {
    u8::from(flags & bald_elf_types::SHF_ALLOC != 0)
        | (u8::from(flags & bald_elf_types::SHF_EXCLUDE != 0) << 1)
        | (u8::from(kind == bald_elf_types::SHT_NOBITS) << 2)
        | (u8::from(kind == bald_elf_types::SHT_NOTE) << 3)
}
#[cold]
pub fn orphan_class(
    sections: &mut Vec<OutputSection>,
    name: &[u8],
    flags: u64,
    kind: u32,
) -> bald_layout_merge_types::OutputSectionId {
    let class = orphan_class_key(flags, kind);
    if let Some(index) = sections.iter().position(|section| {
        section.name.as_ref() == name
            && section.script_command.is_none()
            && orphan_class_key(section.flags, section.sh_type) == class
    }) {
        return bald_layout_merge_types::OutputSectionId::from_usize_unchecked(index);
    }
    let mut section = empty_section(
        name,
        flags
            & (bald_elf_types::SHF_ALLOC
                | bald_elf_types::SHF_WRITE
                | bald_elf_types::SHF_EXECINSTR
                | bald_elf_types::SHF_TLS
                | bald_elf_types::SHF_EXCLUDE),
        kind,
    );
    section.script_name_primary = false;
    sections.push(section);
    bald_layout_merge_types::OutputSectionId::from_usize_unchecked(sections.len() - 1)
}

#[inline(always)]
pub fn compatible(section: &OutputSection, flags: u64, kind: u32, lld: bool) -> bool {
    lld || section.script_command.is_some()
        || orphan_class_key(section.flags, section.sh_type) == orphan_class_key(flags, kind)
}

/// Place ordinary contributions after a newly reserved merged prefix.
pub fn append_tail(
    outputs: &mut [OutputSection],
    placements: &mut [&mut [bald_layout_placement::Placement]],
    id: bald_layout_merge_types::OutputSectionId,
    size: u64,
    alignment: u64,
) {
    let start = bald_arithmetic::align_up_pow2(outputs[id].size, alignment);
    for file in placements.iter_mut() {
        for placement in file.iter_mut() {
            if placement.out_sec.output_section() == Some(id) {
                placement.offset += start;
            }
        }
    }
    outputs[id].size = start + size;
}
