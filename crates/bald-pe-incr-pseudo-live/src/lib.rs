//! Native MinGW table transactions consume only the objects already selected
//! for replay. Ordinary PE images return before constructing any side state.
#![forbid(unsafe_code)]
use bald_coff::CoffObject;
use bald_coff_types::{
    IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64, IMAGE_FILE_MACHINE_I386,
    IMAGE_SCN_MEM_DISCARDABLE,
};
use bald_pe_incr_image::image::Image;
use bald_pe_incr_model::Resolved;
use bald_pe_incr_place::place::Layout;
use bald_pe_incr_pseudo_patch::{Miss, Plan, Update};
use bald_pe_incr_pseudo_state::{Site, View};
use bald_pe_incr_state::state::{State, name_key};
use bald_relink_reason::{Decline, Kind};
use std::collections::BTreeMap;

pub mod definitions;
pub mod imports;
pub mod lifecycle;
pub mod scope;

fn bits(machine: u16, rtype: u16) -> Result<Option<u32>, Decline> {
    let bits = match (machine, rtype) {
        (_, 0) => return Ok(None),
        (IMAGE_FILE_MACHINE_I386, 0x6 | 0x14) => 32,
        (IMAGE_FILE_MACHINE_AMD64, 1) | (IMAGE_FILE_MACHINE_ARM64, 0xe) => 64,
        (IMAGE_FILE_MACHINE_AMD64, 2 | 4..=9) | (IMAGE_FILE_MACHINE_ARM64, 1 | 0x11) => 32,
        _ => {
            return Err(Decline::new(
                Kind::Capability,
                "an auto-import uses an unsupported runtime relocation",
            ));
        }
    };
    Ok(Some(bits))
}

/// Collect rows from actual placed contributions, including empty replacements
/// for source owners whose last reference disappeared. No other owner is read.
fn rows(
    state: &State<'_>,
    view: View<'_>,
    objects: &[(usize, CoffObject<'_>)],
    layouts: &[Layout],
) -> Result<BTreeMap<u32, Vec<Site>>, Decline> {
    let mut replacements = BTreeMap::new();
    let aliases = view.aliases();
    for ((owner, object), layout) in objects.iter().zip(layouts) {
        let mut sites = Vec::new();
        let mut keys = None;
        // Full links enumerate input sections, not allocator placement order.
        let mut placed: Vec<_> = layout.placed.iter().collect();
        placed.sort_unstable_by_key(|p| p.section);
        for p in placed {
            let section = &object.sections[p.section];
            if section.characteristics & IMAGE_SCN_MEM_DISCARDABLE != 0 {
                continue;
            }
            for reloc in object.relocs(p.section) {
                let symbol = object
                    .symbols
                    .get(reloc.symbol.index())
                    .ok_or("missing pseudo source symbol")?;
                if symbol.section_number != 0 || symbol.value != 0 {
                    continue;
                }
                let source = name_key(object.symbol_name(symbol));
                let Some(alias) = aliases.get(source) else {
                    continue;
                };
                if !alias.owned || aliases.get(alias.base).is_some_and(|base| !base.owned) {
                    continue;
                }
                let import = state
                    .resolve_key(alias.import)
                    .ok_or("auto-import lost its IAT provider")?;
                if state.resolve_key(source) != Some(import) {
                    return Err(Decline::new(
                        Kind::Capability,
                        "auto-import binding class changed without a provenance update",
                    ));
                }
                let Some(bits) = bits(state.machine, reloc.rtype)? else {
                    continue;
                };
                if (reloc.virtual_address as usize)
                    .checked_add(bits as usize / 8)
                    .is_none_or(|end| end > object.section_data(section).len())
                {
                    return Err("runtime pseudo-relocation extends past its contribution".into());
                }
                if keys.is_none() {
                    let roles = bald_pe_comdat::comdat_info(object).map_err(|e| e.to_string())?;
                    keys = Some(bald_pe_incr_model::keys::section_keys(object, &roles));
                }
                let keys = keys.as_ref().unwrap();
                let rva = state.outputs[p.out as usize]
                    .rva
                    .checked_add(p.off)
                    .and_then(|rva| rva.checked_add(u64::from(reloc.virtual_address)))
                    .and_then(|rva| u32::try_from(rva).ok())
                    .ok_or("pseudo site exceeds PE limits")?;
                sites.push(Site {
                    import: alias.import,
                    source,
                    section: name_key(&keys[p.section]),
                    offset: reloc.virtual_address,
                    bits,
                    rva,
                    ordinal: u32::try_from(p.section).map_err(|_| "pseudo section exceeds u32")?,
                });
            }
        }
        replacements.insert(
            u32::try_from(*owner).map_err(|_| "pseudo owner exceeds u32")?,
            sites,
        );
    }
    Ok(replacements)
}

// Keep absent-feature checks in the caller: entering the full repair routine
// needlessly faults in its code and stack on ordinary warm links.
#[inline(always)]
pub fn prepare(
    state: &mut State<'_>,
    objects: &[(usize, CoffObject<'_>)],
    layouts: &[Layout],
) -> Result<Option<Plan>, Decline> {
    if state.pseudo.is_none() {
        return Ok(None);
    }
    prepare_present(state, objects, layouts)
}

#[inline(never)]
fn prepare_present(
    state: &mut State<'_>,
    objects: &[(usize, CoffObject<'_>)],
    layouts: &[Layout],
) -> Result<Option<Plan>, Decline> {
    let Some(bytes) = state.pseudo.take() else {
        return Ok(None);
    };
    let result: Result<Option<Plan>, Decline> = (|| {
        let view = View::parse(&bytes).ok_or("unreadable runtime pseudo-relocation ledger")?;
        if view.table.used == 0 && view.aliases().rows().len() == 0 {
            return Ok(None);
        }
        let replacements = rows(state, view, objects, layouts)?;
        // Resolve only the imports in the regenerated runtime table. The
        // planner's unchanged path performs neither this walk nor allocation.
        let shared = std::cell::RefCell::new(&mut *state);
        let update = bald_pe_incr_pseudo_patch::prepare(
            view,
            &replacements,
            false,
            |used| {
                bald_pe_incr_pseudo_patch::allocation::allocate(
                    &mut shared.borrow_mut().outputs,
                    view.table,
                    used,
                )
            },
            |key| match shared.borrow().resolve_key(key)? {
                Resolved::Address(rva) | Resolved::Defined { rva, .. } => u32::try_from(rva).ok(),
                Resolved::Absolute(_) | Resolved::Gone => None,
            },
        )
        .map_err(|miss| {
            Decline::new(
                match miss {
                    Miss::Capacity => Kind::Capacity,
                    Miss::Ledger => Kind::State,
                    Miss::Allocation | Miss::Import => Kind::Proof,
                },
                format!("runtime pseudo-relocation transaction: {miss:?}"),
            )
        })?;
        match update {
            Update::Unchanged => Ok(None),
            Update::Replace(plan) => {
                let old = plan.bindings(true);
                let new = plan.bindings(false);
                for ((key, old), (_, new)) in old.into_iter().zip(new) {
                    if state.resolve_key(key) != Some(old) {
                        return Err("runtime pseudo-relocation bound ownership changed".into());
                    }
                    state.add(key, new);
                }
                Ok(Some(plan))
            }
        }
    })();
    state.pseudo = Some(bytes);
    result
}

pub fn write(state: &mut State<'_>, plan: Plan, image: &mut Image<'_>) -> Result<(), String> {
    let output = state
        .outputs
        .get(plan.table.output as usize)
        .ok_or("missing pseudo output")?;
    let offset = u64::from(plan.table.rva)
        .checked_sub(output.rva)
        .ok_or("pseudo table precedes output")?;
    let file = output
        .file_off
        .checked_add(offset)
        .and_then(|n| usize::try_from(n).ok())
        .ok_or("pseudo table file offset overflows")?;
    if let Some(clear) = plan.clear {
        let output = state
            .outputs
            .get(plan.previous.output as usize)
            .ok_or("missing retired pseudo output")?;
        let off = u64::from(clear.start)
            .checked_sub(output.rva)
            .ok_or("retired pseudo table precedes output")?;
        image.fill(
            usize::try_from(output.file_off + off).map_err(|_| "pseudo offset exceeds usize")?,
            (clear.end - clear.start) as usize,
            0,
        )?;
    }
    image.write(file, &plan.bytes)?;
    state.pseudo = Some(plan.ledger);
    Ok(())
}
