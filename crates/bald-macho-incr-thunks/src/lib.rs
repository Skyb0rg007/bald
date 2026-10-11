//! Thunks: the 12 bytes a moved function leaves at the address other code
//! reaches it by, and the changed objects' own references sent there.

use bald_macho_incr_place::place::{Mini, THUNK_SIZE};
use bald_macho_types::{
    ARM64_RELOC_ADDEND, ARM64_RELOC_PAGE21, ARM64_RELOC_PAGEOFF12, ARM64_RELOC_SUBTRACTOR,
    ARM64_RELOC_UNSIGNED,
};
use rustc_hash::FxHashMap;

/// A branch from `at` to `target`: `b`, or `adrp`, `add` and `br` through
/// x16, which a call may clobber.
pub fn code(at: u64, target: u64) -> Vec<u8> {
    let distance = target as i64 - at as i64;
    let words: [u32; 3] = if (-(1 << 27)..(1 << 27)).contains(&distance) {
        let imm26 = ((distance >> 2) as u32) & 0x03ff_ffff;
        [0x1400_0000 | imm26, 0xd420_0000, 0xd420_0000]
    } else {
        let pages = ((target & !0xfff) as i64 - (at & !0xfff) as i64) >> 12;
        [
            bald_aarch64_encoding::patch_adr(0x9000_0010, pages),
            0x9100_0210 | (((target & 0xfff) as u32) << 10),
            0xd61f_0200,
        ]
    };
    debug_assert_eq!(words.len() as u64 * 4, THUNK_SIZE);
    words.iter().flat_map(|word| word.to_le_bytes()).collect()
}

/// Send each changed object's references to a thunked function it defines
/// to the thunk, but for direct calls: its address is the thunk's.
pub fn redirect(
    mini: &Mini,
    buffer: &mut [u8],
    file_offset: &dyn Fn(usize, usize) -> Option<usize>,
) -> Result<(), String> {
    let thunked: FxHashMap<_, u64> = (mini.thunks.iter())
        .map(|thunk| (thunk.name, thunk.at))
        .collect();
    for &(object_index, atom_index, state) in &mini.placed {
        let Some(base) = file_offset(object_index, atom_index) else {
            continue;
        };
        let object = &mini.objects[object_index];
        let atom = &object.sections[atom_index];
        let mut addend = 0i64;
        let mut subtracted = false;
        for relocation in &atom.relocs {
            let r_type = relocation.r_type();
            if r_type == ARM64_RELOC_ADDEND {
                addend = relocation.arm64_addend();
                continue;
            }
            if r_type == ARM64_RELOC_SUBTRACTOR {
                subtracted = true;
                continue;
            }
            let pending = std::mem::take(&mut addend);
            // A symbol difference measures the code where it is, as the
            // relocation already wrote it: no pointer to redirect.
            if std::mem::take(&mut subtracted) {
                continue;
            }
            if !relocation.is_extern() {
                continue;
            }
            let symbol = relocation.symbolnum() as usize;
            if !object
                .symbols
                .get(symbol)
                .is_some_and(|symbol| symbol.is_defined_sect())
            {
                continue;
            }
            let name =
                mini.object_names
                    .get(bald_macho_ids::InputSymbolId::from_indices_unchecked(
                        object_index,
                        symbol,
                    ));
            let Some(&thunk) = thunked.get(&name) else {
                continue;
            };
            let offset = relocation.r_address as usize;
            let field = base + offset;
            let place = state.addr + offset as u64;
            let word = |buffer: &[u8]| -> Result<u32, String> {
                let bytes = buffer
                    .get(field..field + 4)
                    .ok_or("a relocation lies outside the image")?;
                Ok(u32::from_le_bytes(bytes.try_into().unwrap_or_default()))
            };
            match r_type {
                ARM64_RELOC_PAGE21 => {
                    let target = thunk.wrapping_add_signed(pending);
                    let pages = ((target & !0xfff) as i64 - (place & !0xfff) as i64) >> 12;
                    let insn = bald_aarch64_encoding::patch_adr(word(buffer)?, pages);
                    buffer[field..field + 4].copy_from_slice(&insn.to_le_bytes());
                }
                ARM64_RELOC_PAGEOFF12 => {
                    let target = thunk.wrapping_add_signed(pending);
                    let insn = word(buffer)?;
                    let offset = (target & 0xfff) as u32;
                    let shift = bald_aarch64_encoding::imm12_scale(insn);
                    if offset & ((1 << shift) - 1) != 0 {
                        return Err(format!(
                            "a load or store at {place:#x} reaches {target:#x}, \
                             not {}-byte aligned",
                            1 << shift
                        ));
                    }
                    let insn = bald_aarch64_encoding::patch_field(insn, 10, 12, offset >> shift);
                    buffer[field..field + 4].copy_from_slice(&insn.to_le_bytes());
                }
                ARM64_RELOC_UNSIGNED if relocation.length() == 3 && !relocation.pcrel() => {
                    // An extern pointer's addend is in the field.
                    let bytes = object.section_bytes(atom);
                    let implicit = bytes.get(offset..offset + 8).map_or(0, |field| {
                        i64::from_le_bytes(field.try_into().unwrap_or_default())
                    });
                    let value = thunk.wrapping_add_signed(implicit);
                    buffer
                        .get_mut(field..field + 8)
                        .ok_or("a relocation lies outside the image")?
                        .copy_from_slice(&value.to_le_bytes());
                }
                _ => {}
            }
        }
    }
    Ok(())
}
