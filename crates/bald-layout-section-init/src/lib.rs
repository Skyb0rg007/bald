//! Initial empty output-section records.
#![forbid(unsafe_code)]
pub mod classes;

use bald_address_domains::FileOffset;
use bald_address_domains::Lma;
use bald_layout_merge_types::OutputSection;

#[inline]
pub fn empty_section(name: &[u8], flags: u64, sh_type: u32) -> OutputSection {
    OutputSection {
        mbind_node: 0,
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
    (u8::from(flags & 0x0100_0000 != 0) << 4)
        | u8::from(sh_type == SHT_NOTE)
        | (u8::from(sh_type == SHT_NOBITS) << 1)
        | (u8::from(flags & SHF_ALLOC != 0) << 2)
        | (u8::from(flags & SHF_EXCLUDE != 0) << 3)
}

/// The ordinary same-type path compares identity flags without constructing
/// two class keys. Other payload types retain the complete class policy.
#[inline(always)]
pub fn compatible(left_flags: u64, left_type: u32, right_flags: u64, right_type: u32) -> bool {
    use bald_elf_types::{SHF_ALLOC, SHF_EXCLUDE, SHT_NOBITS, SHT_NOTE};
    (left_flags ^ right_flags) & (SHF_ALLOC | SHF_EXCLUDE | 0x0100_0000) == 0
        && (left_type == right_type
            || (left_type == SHT_NOTE) == (right_type == SHT_NOTE)
                && (left_type == SHT_NOBITS) == (right_type == SHT_NOBITS))
}

/// The common identical-type case needs only a masked flag comparison.
#[inline(always)]
pub fn same_class(a_flags: u64, a_type: u32, b_flags: u64, b_type: u32, lld: bool) -> bool {
    if !lld && (a_flags ^ b_flags) & (bald_elf_types::SHF_ALLOC | bald_elf_types::SHF_EXCLUDE | 0x0100_0000) != 0 {
        return false;
    }
    a_type == b_type || same_payload_class(a_type, b_type, lld)
}
#[cold]
fn same_payload_class(a: u32, b: u32, lld: bool) -> bool {
    use bald_elf_types::{SHT_NOBITS, SHT_NOTE};
    (a == SHT_NOTE) == (b == SHT_NOTE) && (lld || (a == SHT_NOBITS) == (b == SHT_NOBITS))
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

/// Canonical payload statements of the GNU built-in script. Their inputs
/// share statement order rather than the orphan payload-type partition.
#[inline]
pub fn default_statement(name: &[u8]) -> bool {
    matches!(
        name,
        b".text"
            | b".data"
            | b".data1"
            | b".data.rel.ro"
            | b".rodata"
            | b".rodata1"
            | b".tdata"
            | b".tbss"
            | b".bss"
            | b".srodata"
            | b".ldata"
            | b".lrodata"
            | b".lbss"
            | b".init_array"
            | b".fini_array"
            | b".preinit_array"
            | b".gcc_except_table"
    )
}
