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
pub fn code(arch: bald_macho_core::Arch, at: u64, target: u64) -> Result<Vec<u8>, String> {
    if arch == bald_macho_core::Arch::X86_64 {
        let delta = i32::try_from(i128::from(target) - i128::from(at) - 5)
            .map_err(|_| "an x86-64 thunk is out of range")?;
        let mut code = vec![0xcc; THUNK_SIZE as usize];
        code[0] = 0xe9;
        code[1..5].copy_from_slice(&delta.to_le_bytes());
        return Ok(code);
    }
    const _: () = assert!(bald_macho_thunks::THUNK_SIZE == THUNK_SIZE);
    bald_macho_thunks::code(at, target)
        .map(|bytes| bytes.to_vec())
        .map_err(|error| error.to_string())
}

/// Send each changed object's references to a thunked function it defines
/// to the thunk, but for direct calls: its address is the thunk's.
pub fn redirect(
    mini: &Mini,
    buffer: &mut [u8],
    file_offset: &dyn Fn(usize, usize) -> Option<usize>,
) -> Result<(), String> {
    if mini.arch == bald_macho_core::Arch::X86_64 {
        reject_implicit_addresses(mini)?;
    }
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
            if mini.arch == bald_macho_core::Arch::Arm64 && r_type == ARM64_RELOC_ADDEND {
                addend = relocation.arm64_addend();
                continue;
            }
            if (mini.arch == bald_macho_core::Arch::Arm64 && r_type == ARM64_RELOC_SUBTRACTOR)
                || (mini.arch == bald_macho_core::Arch::X86_64
                    && r_type == bald_macho_types::X86_64_RELOC_SUBTRACTOR)
            {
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
            if mini.arch == bald_macho_core::Arch::X86_64 {
                use bald_macho_types::{
                    X86_64_RELOC_BRANCH, X86_64_RELOC_GOT, X86_64_RELOC_GOT_LOAD,
                    X86_64_RELOC_SIGNED, X86_64_RELOC_SIGNED_1, X86_64_RELOC_SIGNED_2,
                    X86_64_RELOC_SIGNED_4, X86_64_RELOC_UNSIGNED,
                };
                // Direct calls may use the body; GOT entries already contain
                // the public thunk address, allocated by the slot pass.
                if matches!(
                    r_type,
                    X86_64_RELOC_BRANCH | X86_64_RELOC_GOT | X86_64_RELOC_GOT_LOAD
                ) {
                    continue;
                }
                let offset = relocation.r_address as usize;
                let field = base + offset;
                let width = relocation.field_width();
                let raw = object
                    .section_bytes(atom)
                    .get(offset..offset + width)
                    .ok_or("a pointer lies outside its atom")?;
                let bytes = if r_type == X86_64_RELOC_UNSIGNED && width == 8 && !relocation.pcrel()
                {
                    let implicit =
                        i64::from_le_bytes(raw.try_into().map_err(|_| "invalid pointer width")?);
                    thunk.wrapping_add_signed(implicit).to_le_bytes().to_vec()
                } else if matches!(
                    r_type,
                    X86_64_RELOC_SIGNED
                        | X86_64_RELOC_SIGNED_1
                        | X86_64_RELOC_SIGNED_2
                        | X86_64_RELOC_SIGNED_4
                ) && width == 4
                    && relocation.pcrel()
                {
                    // For extern SIGNED_N the trailing-immediate adjustment
                    // cancels: the input addend already includes it.
                    let implicit = i32::from_le_bytes(
                        raw.try_into().map_err(|_| "invalid displacement width")?,
                    );
                    let value = i128::from(thunk) + i128::from(implicit)
                        - i128::from(state.addr + offset as u64)
                        - 4;
                    i32::try_from(value)
                        .map_err(|_| "an x86-64 thunk reference is out of range")?
                        .to_le_bytes()
                        .to_vec()
                } else {
                    return Err(
                        "an x86-64 moved function has an unsupported address relocation".into(),
                    );
                };
                buffer
                    .get_mut(field..field + bytes.len())
                    .ok_or("a pointer lies outside the image")?
                    .copy_from_slice(&bytes);
                continue;
            }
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
                    let insn = redirect_page21(word(buffer)?, place, target)?;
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

/// An assembler can resolve `lea function(%rip), reg` inside the same
/// atom, leaving no relocation. Moving that atom preserves the displacement
/// to its body, but pointers held elsewhere still name its public thunk.
/// The expression can include an arbitrary addend, so a target outside the
/// atom cannot prove that the address is unrelated to a thunked function.
/// Without an instruction decoder we cannot rewrite those fields safely.
/// Scan conservatively: false positives only decline a patch, never edit
/// bytes which might be an immediate or inline data rather than an opcode.
fn reject_implicit_addresses(mini: &Mini) -> Result<(), String> {
    for &(object_index, atom_index, _) in &mini.placed {
        let object = &mini.objects[object_index];
        let atom = &object.sections[atom_index];
        if atom.flags & bald_macho_types::S_ATTR_PURE_INSTRUCTIONS == 0 {
            continue;
        }
        let bytes = object.section_bytes(atom);
        for (offset, field) in bytes.windows(6).enumerate() {
            if field[0] != 0x8d || field[1] & 0xc7 != 0x05 {
                continue;
            }
            if atom
                .relocs
                .iter()
                .any(|r| r.r_address as usize == offset + 2)
            {
                continue;
            }
            return Err(
                "a moved x86-64 function has an assembler-resolved address reference".into(),
            );
        }
    }
    Ok(())
}

/// Redirect an ADRP to the public thunk without truncating its page distance.
fn redirect_page21(instruction: u32, place: u64, target: u64) -> Result<u32, String> {
    let pages = (i128::from(target & !0xfff) - i128::from(place & !0xfff)) >> 12;
    if !(-(1 << 20)..(1 << 20)).contains(&pages) {
        return Err(format!(
            "an ARM64 thunk reference at {place:#x} cannot reach {target:#x}"
        ));
    }
    Ok(bald_aarch64_encoding::patch_adr(instruction, pages as i64))
}

#[cfg(test)]
mod tests {
    use super::{code, redirect_page21};
    use bald_macho_core::Arch;

    #[test]
    fn incremental_thunks_refuse_unencodable_page_distances() {
        assert!(code(Arch::Arm64, 0x1_0000_1ffc, 0x2_0000_1ff8).is_err());
        let bytes = code(Arch::Arm64, 0x2_0000_1ffc, 0x1_0000_1000).unwrap();
        let instruction = u32::from_le_bytes(bytes[..4].try_into().unwrap());
        assert_eq!(
            bald_aarch64_encoding::adr_immediate(instruction),
            -(1 << 20)
        );
    }

    #[test]
    fn redirected_page_references_do_not_wrap() {
        let instruction = 0x9000_0008; // ADRP X8
        assert!(redirect_page21(instruction, 0x1_0000_1ffc, 0x2_0000_1ff8).is_err());
        assert!(redirect_page21(instruction, 4, (1 << 63) + 4).is_err());
        for pages in [-(1i64 << 20), -1, 0, 1, (1 << 20) - 1] {
            let place = 0x2_0000_0000u64;
            let target = place.wrapping_add_signed(pages << 12) + 0xfff;
            let patched = redirect_page21(instruction, place + 0xffc, target).unwrap();
            assert_eq!(patched & 0x9f00_001f, instruction);
            assert_eq!(bald_aarch64_encoding::adr_immediate(patched), pages);
        }
    }
}
