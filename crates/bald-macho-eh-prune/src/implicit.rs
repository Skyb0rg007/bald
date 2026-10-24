//! Explicit relocations for the `__eh_frame` pointers an assembler resolved
//! in place.

use bald_macho_input::MachoObject;
use bald_macho_types::{
    ARM64_RELOC_SUBTRACTOR, CPU_TYPE_X86_64, RelocationInfo, X86_64_RELOC_SUBTRACTOR,
};
use rayon::prelude::*;
use rustc_hash::FxHashSet;

/// `*_RELOC_UNSIGNED`, 0 on both arm64 and x86-64.
const UNSIGNED: u32 = 0;
/// DWARF `DW_EH_PE_pcrel`, in the application bits of a pointer encoding.
const PCREL: u8 = 0x10;

/// Give each FDE pointer the assembler stored as a resolved pc-relative
/// value, with no relocation, an explicit SUBTRACTOR/UNSIGNED pair.
///
/// LLVM does this for x86-64: an FDE's `pc_begin` and LSDA pointer name
/// code and tables in the same object, so the assembler writes their
/// in-object distance and emits nothing for the linker to see. Copied as
/// they are, they point wherever the in-object distance lands once the
/// sections move, and `__unwind_info` finds no FDE for the function. ld64
/// and lld recover the target from that distance; here it becomes a
/// section-based pair, `target - field`, which relocation, pruning and
/// liveness all already understand: the field holds `target_in - field_in`,
/// exactly what a section-based pair's field holds.
///
/// Runs after atom splitting, so the target is named by the atom that
/// holds it.
pub fn explicit_frame_pointers(objects: &mut [MachoObject]) {
    objects.par_iter_mut().for_each(|object| {
        let Some(index) = (object.sections.iter()).position(|s| s.sectname == "__eh_frame") else {
            return;
        };
        let added = implicit_pairs(object, index);
        object.sections[index].relocs.extend(added);
    });
}

/// The pairs `explicit_frame_pointers` adds to section `index`.
fn implicit_pairs(object: &MachoObject, index: usize) -> Vec<RelocationInfo> {
    let section = &object.sections[index];
    let bytes = object.section_bytes(section);
    let subtractor = u32::from(if object.cputype == CPU_TYPE_X86_64 {
        X86_64_RELOC_SUBTRACTOR
    } else {
        ARM64_RELOC_SUBTRACTOR
    });
    let relocated: FxHashSet<i32> = section.relocs.iter().map(|r| r.r_address).collect();
    // Where an in-object address lies: (start, end, section ordinal).
    let mut ranges: Vec<(u64, u64, u32)> = (object.sections.iter().enumerate())
        .filter(|&(i, s)| i != index && s.size > 0)
        .filter_map(|(i, s)| {
            Some((
                s.addr,
                s.addr.checked_add(s.size)?,
                u32::try_from(i + 1).ok()?,
            ))
        })
        .collect();
    ranges.sort_unstable();
    let Ok(own) = u32::try_from(index + 1) else {
        return Vec::new();
    };
    let mut pairs = Vec::new();
    let mut add = |at: usize, encoding: u8, limit: usize| {
        let width = match encoding & 0x0f {
            0x00 | 0x04 | 0x0c => 8usize,
            0x03 | 0x0b => 4,
            _ => return,
        };
        if at.checked_add(width).is_none_or(|end| end > limit) {
            return;
        }
        if encoding & 0x70 != PCREL {
            return;
        }
        let Ok(address) = i32::try_from(at) else {
            return;
        };
        if relocated.contains(&address) {
            return;
        }
        let value = match width {
            8 => bald_binary_read::read_i64_le(bytes, at),
            _ if encoding & 0x0f == 0x03 => bald_binary_read::read_u32_le(bytes, at).map(i64::from),
            _ => bald_binary_read::read_i32_le(bytes, at).map(i64::from),
        };
        let Some(value) = value.filter(|&value| value != 0) else {
            return;
        };
        let Some(target) =
            (section.addr.checked_add(at as u64)).and_then(|field| field.checked_add_signed(value))
        else {
            return;
        };
        let at = ranges.partition_point(|&(start, _, _)| start <= target);
        let Some(&(_, end, ordinal)) = at.checked_sub(1).and_then(|at| ranges.get(at)) else {
            return;
        };
        if target >= end {
            return;
        }
        let length = if width == 8 { 3u32 } else { 2 };
        let info = |kind: u32, ordinal: u32| (kind << 28) | (length << 25) | ordinal;
        pairs.push(RelocationInfo {
            r_address: address,
            r_info: info(subtractor, own),
        });
        pairs.push(RelocationInfo {
            r_address: address,
            r_info: info(UNSIGNED, ordinal),
        });
    };
    // Each CIE's encodings, by its offset, in section order.
    let mut cies: Vec<(usize, bald_macho_unwind::CieEncodings)> = Vec::new();
    for entry in bald_eh_frame_read::records(bytes) {
        let record = match entry {
            Ok(bald_eh_frame_read::Entry::Terminator { .. }) => continue,
            Ok(bald_eh_frame_read::Entry::Record(record))
                if record.format() == bald_eh_frame_read::Format::Dwarf32 =>
            {
                record
            }
            _ => break,
        };
        if record.is_cie() {
            if let Some(encodings) = bald_macho_unwind::cie_encodings(record.body()) {
                cies.push((record.offset(), encodings));
            }
            continue;
        }
        let Some(cie_at) = usize::try_from(record.id())
            .ok()
            .and_then(|distance| record.id_offset().checked_sub(distance))
        else {
            continue;
        };
        let Ok(found) = cies.binary_search_by_key(&cie_at, |&(offset, _)| offset) else {
            continue;
        };
        let encodings = &cies[found].1;
        let Some(fde) = encodings.fde else {
            continue;
        };
        let Some(width) = bald_macho_unwind::encoded_size(fde) else {
            continue;
        };
        let pc_begin = record.id_offset() + 4;
        let Some(augmentation) = pc_begin
            .checked_add(2 * width)
            .filter(|&end| end <= record.end())
        else {
            continue;
        };
        add(pc_begin, fde, record.end());
        // The augmentation data follows `pc_begin` and `pc_range`; the LSDA
        // pointer opens it.
        let Some(lsda) = encodings.lsda else {
            continue;
        };
        let mut at = augmentation;
        if let Ok(length) = bald_binary_read::leb128::read_uleb128(&bytes[..record.end()], &mut at)
            && let Ok(length) = usize::try_from(length)
            && let Some(end) = at.checked_add(length).filter(|&end| end <= record.end())
        {
            add(at, lsda, end);
        }
    }
    pairs
}
