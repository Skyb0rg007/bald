//! Local symbols in a losing COMDAT address the selected contribution.
use crate::{DiscardedLocal, RelocTargetContext};
use anyhow::Result;
use bald_coff::CoffObject;
use bald_coff_types::Symbol;
use bald_pe_comdat::{Comdat, comdat_info};
use bald_pe_write_plan::RelocTarget;

#[cold]
pub(super) fn resolve(
    object: &CoffObject<'_>,
    symbol: &Symbol,
    context: &RelocTargetContext<'_, '_>,
    policy: DiscardedLocal,
) -> Result<Option<RelocTarget>> {
    let si = symbol.section_number as usize - 1;
    let Some(placement) = context.placements.get(si) else {
        return Ok(None);
    };
    if !placement.dropped || placement.collected {
        return Ok(None);
    }
    let roles = comdat_info(object)?;
    if policy == DiscardedLocal::Zero && roles.get(si).is_some_and(Option::is_some) {
        return Ok(Some(RelocTarget {
            unresolved: false,
            absolute: true,
            rva: 0,
            out: None,
        }));
    }
    let Some(Some(Comdat::Leader { key, .. })) = roles.get(si) else {
        return Ok(None);
    };
    let Some(definition) = context.definitions.get(key) else {
        return Ok(None);
    };
    let Some((oi, sym)) = definition.source() else {
        return Ok(None);
    };
    let Some(selected) = context.objects.get(oi) else {
        return Ok(None);
    };
    let Some(winner) = selected.symbols.get(sym) else {
        return Ok(None);
    };
    let Some(section) = selected
        .sections
        .get(winner.section_number.wrapping_sub(1) as usize)
    else {
        return Ok(None);
    };
    let size = section.size_of_raw_data.max(section.virtual_size);
    let old = &object.sections[si];
    if symbol.value > size
        || symbol.value == size && symbol.value < old.size_of_raw_data.max(old.virtual_size)
    {
        return Ok(None);
    }
    // Leader values need not be zero, nor equal in the selected and losing
    // copies. Retarget the section base, then apply the local symbol offset.
    let Some(base) = definition.rva.checked_sub(u64::from(winner.value)) else {
        return Ok(None);
    };
    Ok(Some(RelocTarget {
        unresolved: false,
        absolute: false,
        rva: base + u64::from(symbol.value),
        out: Some(definition.out),
    }))
}
