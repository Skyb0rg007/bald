//! Persist source-owned synthetic cells without conflating local symbol names.
use bald_macho_incr_slots_state::local_slots::{LocalSlot, LocalSlots};
use bald_macho_incr_state::ImportState;
use bald_macho_names::NameId;
use bald_macho_patch_snapshot::record::IncrementalSource;
use rustc_hash::FxHashSet;
/// Locals cannot be referenced by other source objects. Only the owner of
/// each cell must survive a patch: all of that owner's references are relocated.
pub fn record(link: &IncrementalSource<'_>) -> Option<LocalSlots> {
    let mut slots = LocalSlots::default();
    for (entries, name) in [
        (&link.imports.local_got_symbol, "__got"),
        (&link.imports.tlv_symbol, "__thread_ptrs"),
    ] {
        if entries.is_empty() {
            continue;
        }
        let section = link
            .sections
            .iter()
            .find(|section| section.sectname == name)?;
        let mut owners = vec![u32::MAX; usize::try_from(section.size / 8).ok()?];
        for (&id, &address) in entries {
            let offset = address.checked_sub(section.addr)?;
            if offset % 8 != 0 {
                return None;
            }
            let entry = owners.get_mut(usize::try_from(offset / 8).ok()?)?;
            let owner = id.object().index() as u32;
            if *entry != u32::MAX && *entry != owner {
                return None;
            }
            *entry = owner;
        }
        for (index, object) in owners.into_iter().enumerate() {
            if object != u32::MAX {
                slots.push(LocalSlot {
                    object,
                    slot: section.addr + index as u64 * 8,
                });
            }
        }
    }
    Some(slots)
}

/// Full writer selector cells and strings follow input contributions; stub
/// addresses preserve its first-reference order without another source scan.
pub fn objc(
    link: &IncrementalSource<'_>,
    cursors: &[u64],
    arch: Option<bald_macho_core::Arch>,
) -> bald_macho_incr_slots_state::objc_slots::Slots {
    let mut result = Vec::new();
    if link.imports.objc_stub.is_empty() {
        return Default::default();
    }
    let start = |seg: &str, name: &str| {
        link.sections
            .iter()
            .enumerate()
            .find(|(_, section)| section.segname == seg && section.sectname == name)
            .map(|(index, section)| section.addr + cursors[index])
            .unwrap_or(0)
    };
    let refs = start("__DATA", "__objc_selrefs");
    let mut string = start("__TEXT", "__objc_methname");
    let width = match arch.expect("Objective-C stubs have a source architecture") {
        bald_macho_core::Arch::Arm64 => 32,
        bald_macho_core::Arch::X86_64 => 13,
    };
    let base = link.imports.objc_stub.values().copied().min().unwrap();
    let mut names = vec![None; link.imports.objc_stub.len()];
    for (&name, &stub) in &link.imports.objc_stub {
        names[((stub - base) / width) as usize] = Some((stub, name));
    }
    result.reserve(names.len());
    for (index, entry) in names.into_iter().enumerate() {
        let (stub, name) = entry.expect("contiguous Objective-C stub addresses");
        result.push(bald_macho_incr_slots_state::objc_slots::ObjcSlot {
            stub,
            selref: refs + index as u64 * 8,
            string,
            span: 8,
            users: 0,
        });
        string += (link.names.get(name).len() - b"_objc_msgSend$".len() + 1) as u64;
    }
    bald_macho_incr_slots_state::objc_slots::Slots {
        slots: result,
        base,
        stride: width,
    }
}
/// Selector stubs have one strong underlying runtime import per source object.
pub fn objc_references(refs: &mut Vec<String>, weak: &mut Vec<String>, has_selectors: bool) {
    if has_selectors {
        if !refs.iter().any(|name| name == "_objc_msgSend") {
            refs.push("_objc_msgSend".into());
        }
        weak.retain(|name| name != "_objc_msgSend");
    }
}

pub fn selectors(
    objects: &[bald_macho_input::MachoObject<'_>],
    placements: &bald_macho_core::MachoPlacements,
    names: &bald_macho_names::ObjectNames,
    slots: &rustc_hash::FxHashMap<bald_macho_names::NameId, u64>,
    oi: usize,
) -> bald_macho_incr_slots_state::selector_refs::SelectorRefs {
    if slots.is_empty() {
        return Default::default();
    }
    let object = &objects[oi];
    let Some(arch) = bald_macho_core::Arch::from_cputype(object.cputype) else {
        return Default::default();
    };
    let mut values = Vec::new();
    for (ai, section) in object.sections.iter().enumerate() {
        if placements
            .get(bald_macho_ids::AtomId::from_indices_unchecked(oi, ai))
            .is_none()
        {
            continue;
        }
        for r in &section.relocs {
            if !r.is_extern()
                || !matches!(
                    bald_macho_core::import_ref_kind(arch, r.r_type()),
                    Some(bald_macho_core::ImportRef::Call)
                )
            {
                continue;
            }
            let name = names.get(bald_macho_ids::InputSymbolId::from_indices_unchecked(
                oi,
                r.symbolnum() as usize,
            ));
            if let Some(&stub) = slots.get(&name) {
                values.push(stub);
            }
        }
    }
    bald_macho_incr_slots_state::selector_refs::SelectorRefs::from_values(values.into_iter())
}

pub fn imports(
    link: &IncrementalSource<'_>,
    objc: &bald_macho_incr_slots_state::objc_slots::Slots,
) -> Vec<ImportState> {
    let slots = &link.imports;
    // Every name a linked dylib exports, used or not: a patch that needs a
    // new import finds its dylib here.
    let names: FxHashSet<NameId> = (slots.names.iter().copied())
        .chain(link.import_ordinal.keys().copied())
        .chain(slots.stub.keys().copied())
        .chain(slots.got.keys().copied())
        .chain(slots.tlv.keys().copied())
        .chain(slots.objc_stub.keys().copied())
        .collect();
    // Sort compact identities and strings before constructing the larger
    // records. Moving every record during sorting penalizes dense slot tables.
    let mut names: Vec<_> = names
        .into_iter()
        .map(|name| {
            (
                name,
                String::from_utf8_lossy(link.names.get(name)).into_owned(),
            )
        })
        .collect();
    names.sort_unstable_by(|left, right| left.1.cmp(&right.1));
    names
        .into_iter()
        .map(|(name, spelling)| ImportState {
            name: spelling,
            ordinal: link.import_ordinal.get(&name).map_or_else(
                || {
                    if slots.names.contains(&name) {
                        i64::from(bald_macho_types::BIND_SPECIAL_DYLIB_FLAT_LOOKUP)
                    } else {
                        0
                    }
                },
                |ordinal| ordinal.raw(),
            ),
            weak: link.weak_imports.contains(&name),
            stub: slots.stub.get(&name).copied().unwrap_or(0),
            got: slots.got.get(&name).copied().unwrap_or(0),
            tlv: slots.tlv.get(&name).copied().unwrap_or(0),
            objc_stub: slots.objc_stub.get(&name).copied().unwrap_or(0),
            objc: objc.get(slots.objc_stub.get(&name).copied().unwrap_or(0)),
        })
        .collect()
}
