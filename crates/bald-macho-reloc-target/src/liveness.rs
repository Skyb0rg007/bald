//! Extra literal atoms addressed through a local symbol and an addend.
use bald_binary_read::{read_i32_le, read_i64_le};
use bald_macho_ids::InputSectionId;
use bald_macho_input::{MachoObject, MachoSection};
use bald_macho_types::{
    ARM64_RELOC_AUTHENTICATED_POINTER, ARM64_RELOC_BRANCH26, ARM64_RELOC_PAGE21,
    ARM64_RELOC_PAGEOFF12, ARM64_RELOC_SUBTRACTOR, ARM64_RELOC_UNSIGNED, CPU_TYPE_ARM64,
    X86_64_RELOC_BRANCH, X86_64_RELOC_SIGNED, X86_64_RELOC_SIGNED_1, X86_64_RELOC_SIGNED_2,
    X86_64_RELOC_SIGNED_4, X86_64_RELOC_SUBTRACTOR, X86_64_RELOC_UNSIGNED,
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
    let target = symbol.n_value.wrapping_add_signed(offset);
    let contains = |atom: &MachoSection| target >= atom.addr && target - atom.addr < atom.size;
    if contains(section) {
        return None;
    }
    // This exceptional path can reach an earlier or a later literal. Do
    // not interpret a negative displacement as an unsigned forward offset.
    let same_section =
        |atom: &&MachoSection| atom.segname == section.segname && atom.sectname == section.sectname;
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
