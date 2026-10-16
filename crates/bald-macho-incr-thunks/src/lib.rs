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
    Ok(bald_macho_thunks::code(at, target).to_vec())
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

/// An assembler can resolve `lea function(%rip), reg` inside the same
/// atom, leaving no relocation. Moving that atom preserves the displacement
/// to its body, but pointers held elsewhere still name its public thunk.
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
            let delta = i32::from_le_bytes(field[2..6].try_into().unwrap_or_default());
            let target = (atom.addr + offset as u64 + 6).wrapping_add_signed(i64::from(delta));
            if (atom.addr..atom.addr + atom.size).contains(&target) {
                return Err(
                    "a moved x86-64 function has an assembler-resolved address reference".into(),
                );
            }
        }
    }
    Ok(())
}
