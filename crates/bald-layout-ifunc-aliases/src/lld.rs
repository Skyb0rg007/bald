//! LLD evaluates linker-defined aliases after choosing native IFUNC addresses.
use bald_got_types::GotTarget;
use bald_input_types::{FileRef, GlobalId, InputSymbolId};
use bald_layout_types::{IpltSlotId, IpltTable};
use bald_resolve_types::Resolution;
use rustc_hash::FxHashMap;

fn origin(resolution: &Resolution<'_>, mut id: GlobalId) -> Option<InputSymbolId> {
    for _ in 0..=resolution.script_symbols.len() {
        if let Some(origin) = resolution.globals[id.index()].def.section() {
            return Some(origin);
        }
        id = resolution.script_symbol(id)?.alias?;
    }
    None
}

/// The native spelling whose metadata a linker-defined alias inherits.
pub fn native_owner(files: &[FileRef<'_>], resolution: &Resolution<'_>, id: GlobalId) -> Option<GlobalId> {
    let origin = origin(resolution, id)?;
    let index = origin.sym.index().checked_sub(files[origin.file.index()].first_global)?;
    let owner = *resolution.file_globals[origin.file.index()].get(index)?;
    (owner != id).then_some(owner)
}

/// Compact after personality-specific ranking, so every alias retains its
/// representative's final slot. Native aliases remain distinct input symbols.
pub fn unify(resolution: &Resolution<'_>, iplt: &mut IpltTable) {
    if iplt.keys.len() < 2 || resolution.defsym_aliases.is_empty() && resolution.script_symbols.is_empty() {
        return;
    }
    unify_origins(iplt, |target| match target {
        GotTarget::Global(id) => origin(resolution, id),
        GotTarget::Local(file, sym) => Some(InputSymbolId::new(file, sym)),
    });
}

fn unify_origins(iplt: &mut IpltTable, mut origin: impl FnMut(GotTarget) -> Option<InputSymbolId>) {
    let mut definitions = FxHashMap::default();
    let mut remap = Vec::with_capacity(iplt.keys.len());
    let mut keys = Vec::with_capacity(iplt.keys.len());
    for &target in &iplt.keys {
        let next = IpltSlotId::try_from_usize(keys.len()).unwrap();
        let slot = origin(target).map_or(next, |origin| *definitions.entry(origin).or_insert(next));
        remap.push(slot);
        if slot == next {
            keys.push(target);
        }
    }
    if keys.len() != iplt.keys.len() {
        for slot in iplt.slots.values_mut() {
            *slot = remap[slot.index()];
        }
        iplt.keys = keys;
    }
}

#[cfg(test)]
mod tests {
    use super::unify_origins;
    use bald_got_types::GotTarget;
    use bald_input_types::{FileId, GlobalId, InputSymbolId, SymbolId};
    use bald_layout_types::IpltTable;

    #[test]
    fn ranked_aliases_share_slots_without_coalescing_native_aliases() {
        let target = |id| GotTarget::global(GlobalId::from_u32(id));
        let origin = |sym| InputSymbolId::new(FileId::from_u32(0), SymbolId::from_u32(sym));
        for order in [[3, 2, 1, 0], [0, 1, 2, 3]] {
            let mut iplt = IpltTable::default();
            for id in order {
                assert!(iplt.try_add(target(id)));
            }
            // Names 0 and 3 are linker aliases of the exact same input symbol;
            // 1 is a native alias at the same resolver address, not that symbol.
            unify_origins(&mut iplt, |key| {
                Some(origin(if key == target(0) || key == target(3) {
                    0
                } else if key == target(1) {
                    1
                } else {
                    2
                }))
            });
            assert_eq!(iplt.keys.len(), 3);
            assert_eq!(iplt.slots[&target(0)], iplt.slots[&target(3)]);
            assert_ne!(iplt.slots[&target(0)], iplt.slots[&target(1)]);
            assert_ne!(iplt.slots[&target(0)], iplt.slots[&target(2)]);
            for (index, key) in iplt.keys.iter().enumerate() {
                assert_eq!(iplt.slots[key].index(), index);
            }
        }
    }
}
