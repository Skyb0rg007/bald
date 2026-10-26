//! What a patch proof compares between an object's cached and current
//! bytes. A patch may change only the bytes of plain sections, outside the
//! fields the linker rewrites; everything else must hash the same.

use crate::MemberKind;
use bald_input_fingerprint::probe_hash;
use bald_macho_input::{MachoObject, MachoSection};
use bald_macho_types::{
    ARM64_RELOC_ADDEND, CPU_TYPE_ARM64, CPU_TYPE_X86_64, LOH_ARM64_ADRP_ADD,
    LOH_ARM64_ADRP_ADD_LDR, LOH_ARM64_ADRP_ADD_STR, LOH_ARM64_ADRP_ADRP, LOH_ARM64_ADRP_LDR,
    LOH_ARM64_ADRP_LDR_GOT, LOH_ARM64_ADRP_LDR_GOT_LDR, LOH_ARM64_ADRP_LDR_GOT_STR,
};

/// Every byte of the object but its sections' contents: the header, load
/// commands, section headers, relocations, symbols, strings and hints, and
/// the source path its DWARF names, which the debug map's `N_SO` copies.
/// Equal structures mean equal symbols, relocations and section shapes, so
/// resolution, dead stripping, atom splitting and layout are all unchanged.
pub fn structure(object: &MachoObject) -> u64 {
    let data = object.data;
    let mut ranges: Vec<(usize, usize)> = (object.sections.iter())
        .filter(|section| !section.is_zerofill() && section.size != 0)
        .map(|section| {
            let start = section.offset as usize;
            (start, start + section.size as usize)
        })
        .collect();
    ranges.sort_unstable();
    let source = bald_macho_debug::dwarf_source_path(object);
    let mut hash = mix(
        probe_hash(&(data.len() as u64).to_le_bytes()),
        source.map_or(0, |source| probe_hash(source.as_bytes()) | 1),
    );
    let mut at = 0;
    for (start, end) in ranges {
        let start = start.max(at).min(data.len());
        hash = mix(hash, probe_hash(&data[at..start]));
        at = end.max(at).min(data.len());
    }
    mix(hash, probe_hash(&data[at..]))
}

/// A section's contents.
pub fn content(object: &MachoObject, section: &MachoSection) -> u64 {
    probe_hash(raw_bytes(object, section))
}

/// The section's bytes as the object holds them.
pub fn raw_bytes<'a>(object: &MachoObject<'a>, section: &MachoSection) -> &'a [u8] {
    if section.is_zerofill() || section.size == 0 {
        return &[];
    }
    let start = section.offset as usize;
    object
        .data
        .get(start..start + section.size as usize)
        .unwrap_or_default()
}

/// The section-relative byte ranges the linker may rewrite: every
/// relocated field, and every instruction an optimization hint names (the
/// last load of an ADRP/LDR-GOT/LDR chain carries no relocation of its own).
pub fn windows(object: &MachoObject, section: &MachoSection) -> Vec<(u64, u64)> {
    let mut windows: Vec<(u64, u64)> = (section.relocs.iter())
        .filter(|relocation| {
            object.cputype != CPU_TYPE_ARM64 || relocation.r_type() != ARM64_RELOC_ADDEND
        })
        .map(|relocation| {
            let offset = relocation.r_address as u32 as u64;
            let start = if object.cputype == CPU_TYPE_X86_64 {
                offset.saturating_sub(3)
            } else {
                offset
            };
            (start, (1u64 << relocation.length()) + offset - start)
        })
        .collect();
    for hint in &object.optimization_hints {
        let count = match hint.kind {
            LOH_ARM64_ADRP_ADRP
            | LOH_ARM64_ADRP_LDR
            | LOH_ARM64_ADRP_ADD
            | LOH_ARM64_ADRP_LDR_GOT => 2,
            LOH_ARM64_ADRP_ADD_LDR
            | LOH_ARM64_ADRP_LDR_GOT_LDR
            | LOH_ARM64_ADRP_ADD_STR
            | LOH_ARM64_ADRP_LDR_GOT_STR => 3,
            _ => 0,
        };
        for &address in &hint.args[..count] {
            if address >= section.addr && address < section.addr + section.size {
                windows.push((address - section.addr, 4));
            }
        }
    }
    windows.sort_unstable();
    windows.dedup();
    windows
}

/// The bytes under `windows`, which a patch keeps from the old output.
pub fn window_bytes(object: &MachoObject, section: &MachoSection) -> u64 {
    let bytes = raw_bytes(object, section);
    let mut hash = 0x9E37_79B9_7F4A_7C15;
    for (offset, width) in windows(object, section) {
        let start = (offset as usize).min(bytes.len());
        let end = (start + width as usize).min(bytes.len());
        hash = mix(mix(hash, offset), probe_hash(&bytes[start..end]));
    }
    hash
}

/// Whether the object is one a patch can handle at all.
pub fn supported(object: &MachoObject) -> bool {
    matches!(object.cputype, CPU_TYPE_ARM64 | CPU_TYPE_X86_64)
}

/// Whether a section's bytes reach the output verbatim, outside the
/// relocated windows, so that new bytes can simply replace old ones.
/// Literal sections are split and merged by content, metadata sections are
/// read by the linker, and unwind sections are rewritten into other tables.
pub fn plain(section: &MachoSection) -> bool {
    const REGULAR: u32 = 0;
    let segment = matches!(
        section.segname.as_str(),
        "__TEXT" | "__DATA" | "__DATA_CONST"
    );
    let name = section.sectname.as_str();
    let derived = name == "__eh_frame"
        || name == "__unwind_info"
        || name == "__cfstring"
        || name.starts_with("__objc")
        || name.starts_with("__swift");
    section.sect_type() == REGULAR
        && !section.is_zerofill()
        && segment
        && !derived
        && section.rewritten.is_none()
}

fn mix(hash: u64, value: u64) -> u64 {
    (hash ^ value)
        .wrapping_mul(0x0000_0100_0000_01B3)
        .rotate_left(29)
}

/// Large selected raw members whose bytes the plain patch can compare with
/// placed output pages. Other members retain their unchanged-byte shortcut.
pub fn can_omit_member_hash(kind: &MemberKind, data: &[u8]) -> bool {
    data.len() >= 1 << 20
        && data.starts_with(&bald_macho_types::MH_MAGIC_64.to_le_bytes())
        && matches!(kind, MemberKind::Linked(object)
            if object.structure != 0 && object.sections.iter()
                .all(|section| section.patchable || section.atoms.is_empty()))
}
