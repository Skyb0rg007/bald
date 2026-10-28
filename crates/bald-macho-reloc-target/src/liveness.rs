//! Extra literal atoms addressed through a local symbol and an addend.
use bald_binary_read::{read_i32_le, read_i64_le};
use bald_macho_ids::InputSectionId;
use bald_macho_input::{MachoObject, MachoSection};
use bald_macho_types::{
    ARM64_RELOC_AUTHENTICATED_POINTER, ARM64_RELOC_BRANCH26, ARM64_RELOC_PAGE21,
    ARM64_RELOC_PAGEOFF12, ARM64_RELOC_SUBTRACTOR, ARM64_RELOC_UNSIGNED, CPU_TYPE_ARM64,
    S_CSTRING_LITERALS, X86_64_RELOC_BRANCH, X86_64_RELOC_SIGNED, X86_64_RELOC_SIGNED_1,
    X86_64_RELOC_SIGNED_2, X86_64_RELOC_SIGNED_4, X86_64_RELOC_SUBTRACTOR, X86_64_RELOC_UNSIGNED,
};

/// Whether an atom dependency may be encoded in the field's addend.
#[inline]
pub fn has_implicit_addend(arm64: bool, kind: u8) -> bool {
    if arm64 {
        matches!(
            kind,
            ARM64_RELOC_UNSIGNED | ARM64_RELOC_AUTHENTICATED_POINTER
        )
    } else {
        matches!(
            kind,
            X86_64_RELOC_UNSIGNED
                | X86_64_RELOC_SIGNED
                | X86_64_RELOC_SIGNED_1
                | X86_64_RELOC_SIGNED_2
                | X86_64_RELOC_SIGNED_4
                | X86_64_RELOC_BRANCH
        )
    }
}

/// Whether `symbol + addend`, the input address `target`, stays in the
/// symbol's own atom `section`, its end included: a past-the-end pointer
/// (`&array[N]`) is the end of its array, as ld64 and ld64.lld resolve it,
/// not the start of whatever follows, which may be placed elsewhere. C
/// string pieces are cut finer than the assembler's atoms, so there a
/// label's base symbol plus an offset reaching the end names the next one.
#[inline]
pub fn within_own_atom(section: &MachoSection, target: u64) -> bool {
    target >= section.addr
        && (target - section.addr < section.size
            || (target - section.addr == section.size && section.sect_type() != S_CSTRING_LITERALS))
}

/// Relocation application maps local `symbol + addend` through the atom
/// containing that input address. Dead stripping must retain that atom too.
/// The symbol's own atom remains a dependency of the ordinary symbol edge.
#[inline(always)]
pub fn additional_target(
    object: &MachoObject<'_>,
    source: &MachoSection,
    index: usize,
    explicit: i64,
) -> Option<InputSectionId> {
    let arm64 = object.cputype == CPU_TYPE_ARM64;
    let relocation = source.relocs[index];
    if !relocation.is_extern() {
        return None;
    }
    let symbol_index = relocation.symbolnum() as usize;
    let symbol = object.symbols.get(symbol_index)?;
    if symbol.is_ext() || !symbol.is_defined_sect() {
        return None;
    }
    let offset = match (arm64, relocation.r_type()) {
        (true, ARM64_RELOC_PAGE21 | ARM64_RELOC_PAGEOFF12 | ARM64_RELOC_BRANCH26) => explicit,
        (true, ARM64_RELOC_AUTHENTICATED_POINTER) => {
            let at = usize::try_from(relocation.r_address).ok()?;
            explicit.wrapping_add(i64::from(read_i32_le(object.section_bytes(source), at)?))
        }
        (
            false,
            X86_64_RELOC_SIGNED
            | X86_64_RELOC_SIGNED_1
            | X86_64_RELOC_SIGNED_2
            | X86_64_RELOC_SIGNED_4
            | X86_64_RELOC_BRANCH,
        ) => {
            let extra = match relocation.r_type() {
                X86_64_RELOC_SIGNED_1 => 1,
                X86_64_RELOC_SIGNED_2 => 2,
                X86_64_RELOC_SIGNED_4 => 4,
                _ => 0,
            };
            let at = usize::try_from(relocation.r_address).ok()?;
            i64::from(read_i32_le(object.section_bytes(source), at)?) + extra
        }
        (true, ARM64_RELOC_UNSIGNED) | (false, X86_64_RELOC_UNSIGNED) => {
            // A subtractor's shared field combines two symbol addresses;
            // it is not a displacement from either symbol alone.
            let subtractor = if arm64 {
                ARM64_RELOC_SUBTRACTOR
            } else {
                X86_64_RELOC_SUBTRACTOR
            };
            if index > 0 && source.relocs[index - 1].r_type() == subtractor {
                return None;
            }
            let bytes = object.section_bytes(source);
            let at = usize::try_from(relocation.r_address).ok()?;
            let implicit = match relocation.field_width() {
                4 => i64::from(read_i32_le(bytes, at)?),
                8 => read_i64_le(bytes, at)?,
                _ => return None,
            };
            explicit.wrapping_add(implicit)
        }
        _ => return None,
    };
    if offset == 0 {
        return None;
    }
    let original = *object.sym_sect.get(symbol_index)?;
    let section = object.sections.get(original.index())?;
    if section.sect_type() != S_CSTRING_LITERALS {
        return None;
    }
    let target = symbol.n_value.wrapping_add_signed(offset);
    if within_own_atom(section, target) {
        return None;
    }
    let contains = |atom: &MachoSection| target >= atom.addr && target - atom.addr < atom.size;
    // This exceptional path can reach an earlier or a later literal. Do
    // not interpret a negative displacement as an unsigned forward offset.
    let same_section = |atom: &&MachoSection| atom.input_section == section.input_section;
    let index = if target < section.addr {
        object.sections[..original.index()]
            .iter()
            .rev()
            .take_while(same_section)
            .position(contains)
            .map(|distance| original.index() - distance - 1)
    } else {
        object.sections[original.index() + 1..]
            .iter()
            .take_while(same_section)
            .position(contains)
            .map(|distance| original.index() + distance + 1)
    }?;
    Some(InputSectionId::from_usize_unchecked(index))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn atom(flags: u32) -> MachoSection {
        MachoSection {
            segname: "__DATA".into(),
            sectname: "__data".into(),
            addr: 0x100,
            size: 0x20,
            offset: 0,
            align_pow2: 3,
            flags,
            alignment_offset: 0,
            input_section: InputSectionId::from_usize_unchecked(0),
            relocs: Vec::new(),
            rewritten: None,
        }
    }

    #[test]
    fn past_the_end_stays_in_its_atom_except_for_string_pieces() {
        let data = atom(0);
        assert!(within_own_atom(&data, 0x100));
        assert!(within_own_atom(&data, 0x120));
        assert!(!within_own_atom(&data, 0x121));
        assert!(!within_own_atom(&data, 0xff));
        let strings = atom(S_CSTRING_LITERALS);
        assert!(within_own_atom(&strings, 0x11f));
        assert!(!within_own_atom(&strings, 0x120));
    }
}
