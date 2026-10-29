//! The single local RVA fields emitted in traditional GNU import members.
use bald_coff::CoffObject;
use bald_coff_types::{
    IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_I386, IMAGE_REL_AMD64_ADDR32NB,
    IMAGE_REL_I386_DIR32NB, IMAGE_SYM_CLASS_EXTERNAL, IMAGE_SYM_CLASS_WEAK_EXTERNAL,
};
use bald_pe_write_plan::NO_RVA;

/// All checks precede the write. Unusual/malformed fields use ordinary routing,
/// including its overflow/undefined diagnostics and incremental target proofs.
pub fn local(
    object: &CoffObject<'_>,
    section: usize,
    machine: u16,
    local: &[u64],
) -> Option<(usize, u64)> {
    if !object.section_name_at(section).starts_with(b".idata$") {
        return None;
    }
    let mut relocations = object.relocs(section);
    if relocations.len() != 1 {
        return None;
    }
    let Some(relocation) = relocations.next() else {
        return None;
    };
    if !matches!(
        (machine, relocation.rtype),
        (IMAGE_FILE_MACHINE_AMD64, IMAGE_REL_AMD64_ADDR32NB)
            | (IMAGE_FILE_MACHINE_I386, IMAGE_REL_I386_DIR32NB)
    ) {
        return None;
    }
    let Some(symbol) = object.symbols.get(relocation.symbol.index()) else {
        return None;
    };
    if symbol.section_number <= 0
        || matches!(
            symbol.storage_class,
            IMAGE_SYM_CLASS_EXTERNAL | IMAGE_SYM_CLASS_WEAK_EXTERNAL
        )
    {
        return None;
    }
    let Some(&target) = local.get(relocation.symbol.index()) else {
        return None;
    };
    if target == NO_RVA {
        return None;
    }
    Some((relocation.virtual_address as usize, target))
}
