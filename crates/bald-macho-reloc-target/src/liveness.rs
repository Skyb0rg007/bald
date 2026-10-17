//! Extra literal atoms addressed through a local symbol and an addend.
use bald_binary_read::{read_i32_le, read_i64_le};
use bald_macho_ids::InputSectionId;
use bald_macho_input::{MachoObject, MachoSection};
use bald_macho_types::{
    ARM64_RELOC_BRANCH26, ARM64_RELOC_PAGE21, ARM64_RELOC_PAGEOFF12, ARM64_RELOC_SUBTRACTOR,
    ARM64_RELOC_UNSIGNED, CPU_TYPE_ARM64,
};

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
    if object.cputype != CPU_TYPE_ARM64 {
        return None;
    }
    let relocation = source.relocs[index];
    if !relocation.is_extern() {
        return None;
    }
    if explicit == 0 && relocation.r_type() != ARM64_RELOC_UNSIGNED {
        return None;
    }
    let symbol_index = relocation.symbolnum() as usize;
    let symbol = object.symbols.get(symbol_index)?;
    if symbol.is_ext() || !symbol.is_defined_sect() {
        return None;
    }
    let offset = match relocation.r_type() {
        ARM64_RELOC_PAGE21 | ARM64_RELOC_PAGEOFF12 | ARM64_RELOC_BRANCH26 => explicit,
        ARM64_RELOC_UNSIGNED => {
            // A subtractor's shared field combines two symbol addresses;
            // it is not a displacement from either symbol alone.
            if index > 0 && source.relocs[index - 1].r_type() == ARM64_RELOC_SUBTRACTOR {
                return None;
            }
            let bytes = object.section_bytes(source);
            let at = usize::try_from(relocation.r_address).ok()?;
            let implicit = match relocation.field_width() {
                4 => i64::from(read_i32_le(bytes, at)?),
                8 => read_i64_le(bytes, at)?,
                _ => return None,
            };
            // Mirror the writer's local-symbol address lookup.
            if implicit != 0 { implicit } else { explicit }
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
