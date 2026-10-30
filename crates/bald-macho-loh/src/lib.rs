//! ARM64 linker-optimization-hint relaxation, plus the relocation-field and
//! instruction helpers the relocation and link crates share.

use anyhow::{Context, Result};
use bald_binary_write::write_u32_le as write32;
use rustc_hash::{FxHashMap, FxHashSet};

use bald_macho_core::{MachoPlacements, OutSec, read_field, read32};
use bald_macho_ids::{DylibOrdinal, InputSectionId, ObjectId, SymbolId};
use bald_macho_input::MachoObject;
use bald_macho_names::NameId;
use bald_macho_types::{
    LOH_ARM64_ADRP_ADD, LOH_ARM64_ADRP_ADD_LDR, LOH_ARM64_ADRP_ADD_STR, LOH_ARM64_ADRP_ADRP,
    LOH_ARM64_ADRP_LDR, LOH_ARM64_ADRP_LDR_GOT, LOH_ARM64_ADRP_LDR_GOT_LDR,
    LOH_ARM64_ADRP_LDR_GOT_STR, RelocationInfo,
};
use bald_output_field::{Field, LeField};

pub fn relocation_field<'a>(
    out: &'a mut [u8],
    offset: usize,
    width: usize,
    object_name: &str,
) -> Result<LeField<'a>> {
    LeField::at(out, offset, width).with_context(|| {
        format!(
            "{object_name}: relocation field at {offset:#x} (+{width} bytes) is outside the output"
        )
    })
}

pub fn relocation_field32<'a>(
    out: &'a mut [u8],
    offset: usize,
    object_name: &str,
) -> Result<Field<'a, 4>> {
    let output_len = out.len();
    Field::at(out, offset).with_context(|| {
        format!(
            "{object_name}: relocation field at {offset:#x} (+4 bytes) is outside the {output_len:#x}-byte output"
        )
    })
}

#[repr(C)]
#[derive(Clone, Copy)]
struct HintLocation {
    field: usize,
    pc: u64,
    section: InputSectionId,
}

/// The dylib ordinal for an extern relocation targeting an import, if any.
pub fn import_ord(
    obj: &MachoObject,
    r: RelocationInfo,
    name: NameId,
    imports: &FxHashMap<NameId, DylibOrdinal>,
) -> Option<DylibOrdinal> {
    if !r.is_extern() {
        return None;
    }
    let symbol_id = SymbolId::from_raw(r.symbolnum());
    let sym = &obj.symbols[symbol_id.index()];
    if sym.is_defined_sect() || sym.is_absolute() {
        return None;
    }
    imports.get(&name).copied()
}

/// An object's code sections as `(start, end, index)`, by start address.
/// Code sections never overlap, and dead stripping splits an object into a
/// section per function, so hints find theirs by binary search.
fn code_ranges(object: &MachoObject) -> Vec<(u64, u64, usize)> {
    let mut ranges: Vec<_> = (object.sections.iter().enumerate())
        .filter(|(_, sec)| sec.is_code())
        .filter_map(|(si, sec)| Some((sec.addr, sec.addr.checked_add(sec.size)?, si)))
        .collect();
    ranges.sort_unstable();
    ranges
}

fn loh_location(
    out_len: usize,
    out_secs: &[OutSec],
    placements: &MachoPlacements,
    code: &[(u64, u64, usize)],
    oi: ObjectId,
    address: u64,
) -> Option<HintLocation> {
    if address & 3 != 0 {
        return None;
    }
    let address_end = address.checked_add(4)?;
    let at = code
        .partition_point(|&(start, _, _)| start <= address)
        .checked_sub(1)?;
    let &(start, end, si) = code.get(at)?;
    if address_end > end {
        return None;
    }
    let placement = placements.get(bald_macho_ids::AtomId::new(
        oi,
        InputSectionId::from_usize_unchecked(si),
    ))?;
    let output = out_secs.get(placement.out_sec.index())?;
    if output.zerofill {
        return None;
    }
    let offset = address - start;
    let field = u64::from(output.offset)
        .checked_add(placement.offset)?
        .checked_add(offset)?;
    let field = usize::try_from(field).ok()?;
    if field.checked_add(4)? > out_len {
        return None;
    }
    let pc = output
        .addr
        .checked_add(placement.offset)?
        .checked_add(offset)?;
    Some(HintLocation {
        field,
        pc,
        section: InputSectionId::from_usize_unchecked(si),
    })
}

fn adrp_page(instruction: u32, pc: u64) -> Option<u64> {
    if instruction & 0x9f00_0000 != 0x9000_0000 {
        return None;
    }
    let pages = bald_aarch64_encoding::adr_immediate(instruction);
    Some(((pc & !0xfff) as i64).wrapping_add(pages << 12) as u64)
}

fn encode_adr(pc: u64, target: u64, register: u32) -> Option<u32> {
    if register == 31 {
        return None;
    }
    let displacement = i128::from(target) - i128::from(pc);
    if !(-(1i128 << 20)..(1i128 << 20)).contains(&displacement) {
        return None;
    }
    Some(bald_aarch64_encoding::patch_adr(
        0x1000_0000 | register,
        displacement as i64,
    ))
}

fn encode_adrp_add(pc: u64, target: u64, register: u32) -> Option<(u32, u32)> {
    if register == 31 {
        return None;
    }
    let pages = (i128::from(target & !0xfff) - i128::from(pc & !0xfff)) >> 12;
    if !(-(1i128 << 20)..(1i128 << 20)).contains(&pages) {
        return None;
    }
    let adrp = bald_aarch64_encoding::patch_adr(0x9000_0000 | register, pages as i64);
    let add = 0x9100_0000 | (((target as u32) & 0xfff) << 10) | (register << 5) | register;
    Some((adrp, add))
}

fn output_location(
    out_len: usize,
    out_secs: &[OutSec],
    address: u64,
    width: u64,
) -> Option<(usize, &OutSec)> {
    let address_end = address.checked_add(width)?;
    let section = out_secs.iter().find(|section| {
        !section.zerofill
            && address >= section.addr
            && section
                .addr
                .checked_add(section.size)
                .is_some_and(|section_end| address_end <= section_end)
    })?;
    let field = u64::from(section.offset).checked_add(address - section.addr)?;
    let field = usize::try_from(field).ok()?;
    if field.checked_add(usize::try_from(width).ok()?)? > out_len {
        return None;
    }
    Some((field, section))
}

fn adrp_add_target(adrp: u32, adrp_pc: u64, add: u32) -> Option<(u32, u64)> {
    if add & 0xffc0_0000 != 0x9100_0000 {
        return None;
    }
    let register = adrp & 31;
    if register == 31 || (add >> 5) & 31 != register || add & 31 != register {
        return None;
    }
    let target = adrp_page(adrp, adrp_pc)?.checked_add(((add >> 10) & 0xfff) as u64)?;
    Some((register, target))
}

fn relax_adrp_add(out: &mut [u8], adrp_field: usize, adrp_pc: u64, add_field: usize) -> bool {
    let adrp = read32(out, adrp_field);
    let add = read32(out, add_field);
    let Some((register, target)) = adrp_add_target(adrp, adrp_pc, add) else {
        return false;
    };
    let Some(adr) = encode_adr(adrp_pc, target, register) else {
        return false;
    };
    write32(out, adrp_field, adr);
    write32(out, add_field, 0xd503_201f);
    true
}

fn relax_adrp_adrp(
    out: &mut [u8],
    first_field: usize,
    first_pc: u64,
    second_field: usize,
    second_pc: u64,
) -> bool {
    if second_field <= first_field {
        return false;
    }
    let first = read32(out, first_field);
    let second = read32(out, second_field);
    if first & 31 == 31 || first & 31 != second & 31 {
        return false;
    }
    let (Some(first_page), Some(second_page)) =
        (adrp_page(first, first_pc), adrp_page(second, second_pc))
    else {
        return false;
    };
    if first_page != second_page {
        return false;
    }
    write32(out, second_field, 0xd503_201f);
    true
}

fn literal_load(instruction: u32, pc: u64, target: u64) -> Option<u32> {
    let (scale, literal_opcode) = match instruction & 0xffc0_0000 {
        0xb940_0000 => (2, 0x1800_0000),
        0xf940_0000 => (3, 0x5800_0000),
        0xb980_0000 => (2, 0x9800_0000),
        _ => return None,
    };
    let effective_target =
        target.checked_add((((instruction >> 10) & 0xfff) as u64).checked_shl(scale)?)?;
    let displacement = i128::from(effective_target) - i128::from(pc);
    if displacement & 3 != 0 || !(-(1i128 << 20)..(1i128 << 20)).contains(&displacement) {
        return None;
    }
    let immediate = ((displacement >> 2) as u32) & 0x7ffff;
    Some(literal_opcode | (immediate << 5) | (instruction & 31))
}

fn fold_pageoff_into_memory(instruction: u32, target: u64, is_load: bool) -> Option<u32> {
    let (scale, instruction_is_load) = match instruction & 0xffc0_0000 {
        0x3900_0000 => (0, false),
        0x3940_0000 | 0x3980_0000 | 0x39c0_0000 => (0, true),
        0x7900_0000 => (1, false),
        0x7940_0000 | 0x7980_0000 | 0x79c0_0000 => (1, true),
        0xb900_0000 => (2, false),
        0xb940_0000 | 0xb980_0000 => (2, true),
        0xf900_0000 => (3, false),
        0xf940_0000 => (3, true),
        0x3d00_0000 => (0, false),
        0x3d40_0000 => (0, true),
        0x7d00_0000 => (1, false),
        0x7d40_0000 => (1, true),
        0xbd00_0000 => (2, false),
        0xbd40_0000 => (2, true),
        0xfd00_0000 => (3, false),
        0xfd40_0000 => (3, true),
        0x3d80_0000 => (4, false),
        0x3dc0_0000 => (4, true),
        _ => return None,
    };
    if instruction_is_load != is_load {
        return None;
    }
    // Removing a nonzero ADD changes Xn's value. An integer store that also
    // reads Xn/Wn as data must keep it; SIMD registers have a separate bank.
    if !is_load
        && target & 0xfff != 0
        && instruction & (1 << 26) == 0
        && instruction & 31 == (instruction >> 5) & 31
    {
        return None;
    }
    let existing = u64::from((instruction >> 10) & 0xfff) << scale;
    let offset = (target & 0xfff).checked_add(existing)?;
    let alignment = 1u64 << scale;
    if offset & (alignment - 1) != 0 || offset / alignment > 0xfff {
        return None;
    }
    Some((instruction & !(0xfff << 10)) | ((offset as u32 >> scale) << 10))
}

fn relax_adrp_ldr(
    out: &mut [u8],
    adrp_field: usize,
    adrp_pc: u64,
    load_field: usize,
    load_pc: u64,
) -> bool {
    let adrp = read32(out, adrp_field);
    let load = read32(out, load_field);
    if adrp & 31 == 31 || (load >> 5) & 31 != adrp & 31 {
        return false;
    }
    let Some(page) = adrp_page(adrp, adrp_pc) else {
        return false;
    };
    let Some(literal) = literal_load(load, load_pc, page) else {
        return false;
    };
    write32(out, adrp_field, 0xd503_201f);
    write32(out, load_field, literal);
    true
}

fn relax_adrp_add_memory(
    out: &mut [u8],
    adrp_field: usize,
    adrp_pc: u64,
    add_field: usize,
    memory_field: usize,
    memory_pc: u64,
    is_load: bool,
) -> bool {
    let adrp = read32(out, adrp_field);
    let add = read32(out, add_field);
    let Some((target_register, target)) = adrp_add_target(adrp, adrp_pc, add) else {
        return false;
    };
    let memory = read32(out, memory_field);
    if (memory >> 5) & 31 != target_register {
        return false;
    }
    if is_load && let Some(literal) = literal_load(memory, memory_pc, target) {
        write32(out, adrp_field, 0xd503_201f);
        write32(out, add_field, 0xd503_201f);
        write32(out, memory_field, literal);
        return true;
    }
    let Some(folded) = fold_pageoff_into_memory(memory, target, is_load) else {
        return false;
    };
    write32(out, add_field, 0xd503_201f);
    write32(out, memory_field, folded);
    true
}

fn got_target(
    out: &[u8],
    out_secs: &[OutSec],
    rebased_slots: &FxHashSet<u64>,
    adrp: u32,
    adrp_pc: u64,
    load: u32,
) -> Option<(u32, u64)> {
    if load & 0xffc0_0000 != 0xf940_0000 {
        return None;
    }
    let adrp_register = adrp & 31;
    let target_register = load & 31;
    if adrp_register == 31 || target_register != adrp_register || (load >> 5) & 31 != adrp_register
    {
        return None;
    }
    let got_address =
        adrp_page(adrp, adrp_pc)?.checked_add((((load >> 10) & 0xfff) as u64) << 3)?;
    // Only a slot dyld merely slides holds the load's result: an absolute
    // value stays put while the code moves, and dyld re-points a bound or
    // weak-bound slot at whichever definition wins.
    if !rebased_slots.contains(&got_address) {
        return None;
    }
    let (got_field, section) = output_location(out.len(), out_secs, got_address, 8)?;
    if section.sectname != "__got" {
        return None;
    }
    let target = read_field(out, got_field, 8);
    (target != 0).then_some((target_register, target))
}

fn relax_adrp_ldr_got(
    out: &mut [u8],
    out_secs: &[OutSec],
    rebased_slots: &FxHashSet<u64>,
    adrp_field: usize,
    adrp_pc: u64,
    got_load_field: usize,
    tail: Option<GotTail>,
) -> bool {
    let adrp = read32(out, adrp_field);
    let got_load = read32(out, got_load_field);
    let Some((target_register, target)) =
        got_target(out, out_secs, rebased_slots, adrp, adrp_pc, got_load)
    else {
        return false;
    };

    if let Some(tail) = tail {
        let tail_instruction = read32(out, tail.field);
        if tail_instruction & 0x3a00_0000 != 0x3800_0000
            || (tail_instruction >> 5) & 31 != target_register
        {
            return false;
        }
        if tail.is_load
            && let Some(literal) = literal_load(tail_instruction, tail.pc, target)
        {
            write32(out, adrp_field, 0xd503_201f);
            write32(out, got_load_field, 0xd503_201f);
            write32(out, tail.field, literal);
            return true;
        }
    }

    if let Some(adr) = encode_adr(adrp_pc, target, target_register) {
        write32(out, adrp_field, adr);
        write32(out, got_load_field, 0xd503_201f);
    } else if let Some((adrp, add)) = encode_adrp_add(adrp_pc, target, target_register) {
        write32(out, adrp_field, adrp);
        write32(out, got_load_field, add);
    } else {
        return false;
    }
    true
}

#[repr(C)]
#[derive(Clone, Copy)]
struct GotTail {
    field: usize,
    pc: u64,
    is_load: bool,
}

/// Apply every object's safe ARM64 linker optimization hints, after
/// ordinary relocations. `parallel` requires that no folded atom be
/// code: then each object's hints write only its own atoms' instructions
/// (reading the finished GOT), so objects need no ordering between them.
/// Only GOT loads through `rebased_slots`, the slots holding an image
/// address dyld merely slides, are relaxed.
pub fn apply_optimization_hints_arm64(
    out: &mut [u8],
    out_secs: &[OutSec],
    placements: &MachoPlacements,
    objects: &[MachoObject],
    rebased_slots: &FxHashSet<u64>,
    parallel: bool,
) -> usize {
    if !parallel {
        return (objects.iter().enumerate())
            .map(|(oi, object)| apply_object(out, out_secs, placements, rebased_slots, oi, object))
            .sum();
    }
    use rayon::prelude::*;
    let view = bald_parallel_write::SharedMut::new(out);
    let view = &view;
    objects
        .par_iter()
        .enumerate()
        .map(|(oi, object)| {
            // SAFETY: each object's hints write only instructions inside its
            // own placed code atoms, which no other object's atoms overlap.
            let out = unsafe { view.as_mut_slice() };
            apply_object(out, out_secs, placements, rebased_slots, oi, object)
        })
        .sum()
}

fn apply_object(
    out: &mut [u8],
    out_secs: &[OutSec],
    placements: &MachoPlacements,
    rebased_slots: &FxHashSet<u64>,
    oi: usize,
    object: &MachoObject,
) -> usize {
    let oi = ObjectId::from_usize_unchecked(oi);
    if object.optimization_hints.is_empty() {
        return 0;
    }
    let mut applied = 0usize;
    let code = code_ranges(object);
    // Redundant-page hints depend on their first ADRP surviving the other
    // rewrites. Two filtered passes preserve order without allocating.
    for hint in object
        .optimization_hints
        .iter()
        .filter(|hint| hint.kind != LOH_ARM64_ADRP_ADRP)
        .chain(
            object
                .optimization_hints
                .iter()
                .filter(|hint| hint.kind == LOH_ARM64_ADRP_ADRP),
        )
    {
        let Some(first) = loh_location(out.len(), out_secs, placements, &code, oi, hint.args[0])
        else {
            continue;
        };
        let Some(second) = loh_location(out.len(), out_secs, placements, &code, oi, hint.args[1])
        else {
            continue;
        };
        if first.section != second.section || second.pc <= first.pc {
            continue;
        }
        let third = || {
            loh_location(out.len(), out_secs, placements, &code, oi, hint.args[2])
                .filter(|third| third.section == first.section && third.pc > second.pc)
        };
        let changed = match hint.kind {
            LOH_ARM64_ADRP_ADRP => {
                relax_adrp_adrp(out, first.field, first.pc, second.field, second.pc)
            }
            LOH_ARM64_ADRP_ADD => relax_adrp_add(out, first.field, first.pc, second.field),
            LOH_ARM64_ADRP_LDR => {
                relax_adrp_ldr(out, first.field, first.pc, second.field, second.pc)
            }
            LOH_ARM64_ADRP_ADD_LDR | LOH_ARM64_ADRP_ADD_STR => {
                let Some(third) = third() else {
                    continue;
                };
                relax_adrp_add_memory(
                    out,
                    first.field,
                    first.pc,
                    second.field,
                    third.field,
                    third.pc,
                    hint.kind == LOH_ARM64_ADRP_ADD_LDR,
                )
            }
            LOH_ARM64_ADRP_LDR_GOT => relax_adrp_ldr_got(
                out,
                out_secs,
                rebased_slots,
                first.field,
                first.pc,
                second.field,
                None,
            ),
            LOH_ARM64_ADRP_LDR_GOT_LDR | LOH_ARM64_ADRP_LDR_GOT_STR => {
                let Some(third) = third() else {
                    continue;
                };
                relax_adrp_ldr_got(
                    out,
                    out_secs,
                    rebased_slots,
                    first.field,
                    first.pc,
                    second.field,
                    Some(GotTail {
                        field: third.field,
                        pc: third.pc,
                        is_load: hint.kind == LOH_ARM64_ADRP_LDR_GOT_LDR,
                    }),
                )
            }
            _ => false,
        };
        applied += usize::from(changed);
    }
    applied
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn far_direct_address_uses_adrp_add() {
        let pc = 0x1_0000_0400;
        let target = 0x1_0030_0abc;
        assert!(encode_adr(pc, target, 8).is_none());
        let (adrp, add) = encode_adrp_add(pc, target, 8).unwrap();
        assert_eq!(
            adrp_page(adrp, pc).unwrap() + u64::from((add >> 10) & 0xfff),
            target
        );
        assert_eq!(adrp & 31, 8);
        assert_eq!((add >> 5) & 31, 8);
        assert_eq!(add & 31, 8);
    }

    #[test]
    fn mismatched_adrp_add_registers_are_not_relaxed() {
        let adrp_x10 = 0x9000_000a;
        let add_x8_x10 = 0x9100_0000 | (10 << 5) | 8;
        assert!(adrp_add_target(adrp_x10, 0x1_0000_0000, add_x8_x10).is_none());

        let store_w0_x8 = 0xb900_0100;
        let folded = fold_pageoff_into_memory(store_w0_x8, 0x1_0000_0004, false).unwrap();
        assert_eq!((folded >> 10) & 0xfff, 1);
    }

    #[test]
    fn relocation_fields_reject_truncated_output() {
        let mut output = [0u8; 7];
        let error = relocation_field(&mut output, 2, 8, "sample.o")
            .err()
            .unwrap();
        assert!(error.to_string().contains("outside the output"), "{error}");
    }
}
