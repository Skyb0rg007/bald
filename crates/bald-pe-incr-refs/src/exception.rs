//! Exception-table replacement removes records by their owning code ranges.
use bald_coff::CoffObject;
use bald_coff_types::{
    IMAGE_FILE_MACHINE_ARM64, IMAGE_REL_AMD64_ADDR32NB, IMAGE_REL_ARM64_ADDR32NB,
    IMAGE_SCN_CNT_CODE,
};

/// Opaque begin RVAs cannot prove which records a changed object owns. Keep
/// such an object's entire input fixed rather than appending duplicate records.
pub(crate) fn opaque(object: &CoffObject<'_>, section: usize) -> bool {
    let width = if object.header.machine == IMAGE_FILE_MACHINE_ARM64 {
        8
    } else {
        12
    };
    let bytes = object.section_data(&object.sections[section]);
    if bytes.is_empty() {
        return false;
    }
    if !bytes.len().is_multiple_of(width) {
        return true;
    }
    let kind = if object.header.machine == IMAGE_FILE_MACHINE_ARM64 {
        IMAGE_REL_ARM64_ADDR32NB
    } else {
        IMAGE_REL_AMD64_ADDR32NB
    };
    let mut relocs = object.relocs(section).peekable();
    for start in (0..bytes.len()).step_by(width) {
        let Some(reloc) = relocs.next() else {
            return true;
        };
        if reloc.virtual_address as usize != start || reloc.rtype != kind {
            return true;
        }
        let Some(symbol) = object.symbols.get(reloc.symbol.index()) else {
            return true;
        };
        let Some(target) = symbol
            .section_number
            .checked_sub(1)
            .and_then(|index| usize::try_from(index).ok())
            .and_then(|index| object.sections.get(index))
        else {
            return true;
        };
        let addend = u32::from_le_bytes(bytes[start..start + 4].try_into().unwrap());
        if target.characteristics & IMAGE_SCN_CNT_CODE == 0
            || u64::from(symbol.value) + u64::from(addend) >= u64::from(target.size_of_raw_data)
        {
            return true;
        }
        // Input relocation tables with noncanonical ordering cannot establish
        // the per-record ownership proof either.
        while relocs
            .peek()
            .is_some_and(|r| (r.virtual_address as usize) < start + width)
        {
            let at = relocs.next().unwrap().virtual_address as usize;
            if at <= start {
                return true;
            }
        }
    }
    relocs.next().is_some()
}
