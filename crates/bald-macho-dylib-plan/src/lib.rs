//! Which dylibs an image loads, how, and which one each import comes from.

use bald_macho_core::DylibUse;
use bald_macho_dylib::MachoDylib;
use bald_macho_ids::DylibOrdinal;
use bald_macho_names::{NameId, NameTable};
use rustc_hash::{FxHashMap, FxHashSet};

pub struct Plan {
    pub dylibs: Vec<MachoDylib>,
    pub uses: Vec<DylibUse>,
    pub previous: Vec<bald_macho_types::PreviousDylib>,
    pub import_ordinal: FxHashMap<NameId, DylibOrdinal>,
}

/// A `-bundle_loader` executable's exports bind to it, after any dylib's.
/// `dynamic_lookup` names (`-U`) nothing exports are left for dyld to find
/// by flat lookup, as `-undefined dynamic_lookup` leaves every name.
#[inline]
pub fn plan(
    dylibs: Vec<MachoDylib>,
    input_uses: &[DylibUse],
    (loader_exports, dynamic_lookup): (&[Vec<u8>], &[String]),
    names: &mut NameTable,
) -> Plan {
    plan_with_previous(dylibs, input_uses, (loader_exports, dynamic_lookup), names, &[])
}

pub fn plan_with_previous(
    mut dylibs: Vec<MachoDylib>,
    input_uses: &[DylibUse],
    (loader_exports, dynamic_lookup): (&[Vec<u8>], &[String]),
    names: &mut NameTable,
    previous: &[bald_macho_types::PreviousDylib],
) -> Plan {
    // Keep the synthetic file's identity until symbol ownership is proved;
    // a separate input may export the same name under the same install name.
    // Weak, reexport parent, reexported, index: the lowest rank wins.
    type Rank = (bool, usize, bool, usize);
    let mut winners: FxHashMap<&[u8], Option<Rank>> =
        previous.iter().flat_map(|edge| &edge.symbols).map(|symbol| (symbol.as_slice(), None)).collect();
    if !winners.is_empty() {
        for (index, library) in dylibs.iter().enumerate() {
            let usage = input_uses.get(index).copied().unwrap_or_default();
            let weak: FxHashSet<_> = library.weak_exports.iter().map(Vec::as_slice).collect();
            for symbol in &library.exports {
                if let Some(winner) = winners.get_mut(symbol.as_slice()) {
                    let rank = (
                        weak.contains(symbol.as_slice()),
                        usage.reexport_parent.unwrap_or(index),
                        usage.reexport_parent.is_some(),
                        index,
                    );
                    if winner.is_none_or(|old| rank < old) {
                        *winner = Some(rank);
                    }
                }
            }
        }
    }
    let previous: Vec<_> = previous
        .iter()
        .map(|edge| {
            let mut edge = edge.clone();
            edge.symbols
                .retain(|symbol| winners[symbol.as_slice()].is_some_and(|(_, _, _, index)| index == edge.provider));
            edge
        })
        .collect();
    let mut uses = Vec::with_capacity(dylibs.len());
    let mut seen = FxHashMap::default();
    // Ordinary explicit-only links need no precedence table or sorting.
    let mut ranks = input_uses
        .iter()
        .any(|library| library.reexport_parent.is_some())
        .then(|| Vec::<(usize, bool)>::with_capacity(dylibs.len()));
    let mut canonical = (!previous.is_empty() || (ranks.is_some() && input_uses.iter().any(|library| library.weak)))
        .then(|| Vec::with_capacity(dylibs.len()));
    let mut kept_count = 0;
    for index in 0..dylibs.len() {
        let input_use = input_uses.get(index).copied().unwrap_or_default();
        let rank = (input_use.reexport_parent.unwrap_or(index), input_use.reexport_parent.is_some());
        match seen.entry(dylibs[index].install_name.clone()) {
            std::collections::hash_map::Entry::Vacant(slot) => {
                slot.insert(uses.len());
                if let Some(canonical) = &mut canonical {
                    canonical.push(uses.len());
                }
                uses.push(input_use);
                if let Some(ranks) = &mut ranks {
                    ranks.push(rank);
                }
                if index != kept_count {
                    dylibs.swap(index, kept_count);
                }
                kept_count += 1;
            }
            std::collections::hash_map::Entry::Occupied(slot) => {
                // Distinct paths, or one path given twice, can name the same
                // installed library. As in ld64 and ld64.lld, an option on
                // any occurrence (`-weak_framework` beside `-framework`,
                // `-needed-l`, `-reexport-l`, `-upward-l`) applies to the
                // one load command.
                let kept = &mut uses[*slot.get()];
                kept.needed |= input_use.needed;
                kept.weak |= input_use.weak;
                kept.reexport |= input_use.reexport;
                kept.upward |= input_use.upward;
                kept.autolinked &= input_use.autolinked;
                let into = *slot.get();
                if let Some(canonical) = &mut canonical {
                    canonical.push(into);
                }
                if let Some(ranks) = &mut ranks {
                    ranks[into] = ranks[into].min(rank);
                }
                let duplicate = std::mem::take(&mut dylibs[index]);
                bald_macho_dylib_merge::merge(&mut dylibs[into], duplicate);
            }
        }
    }
    dylibs.truncate(kept_count);

    let previous = previous
        .into_iter()
        .map(|edge| bald_macho_types::PreviousDylib {
            provider: canonical.as_ref().map_or(edge.provider, |map| map[edge.provider]),
            parent: canonical.as_ref().map_or(edge.parent, |map| map[edge.parent]),
            symbols: edge.symbols,
        })
        .collect();
    if let Some(canonical) = canonical {
        // A later weak occurrence also weakens its public reexports. Build the
        // inheritance edges after duplicate options have been combined, using
        // canonical indices even when either endpoint had repeated inputs.
        // Only weak links with reexports allocate this graph; a queue visits each
        // newly weak library and its outgoing edges once, including cycles.
        let mut heads = vec![usize::MAX; uses.len()];
        let mut edges = Vec::new();
        for (index, input_use) in input_uses.iter().take(canonical.len()).enumerate() {
            if let Some(parent) = input_use.reexport_parent.and_then(|parent| canonical.get(parent)) {
                edges.push((canonical[index], heads[*parent]));
                heads[*parent] = edges.len() - 1;
            }
        }
        let mut queue: Vec<_> =
            uses.iter().enumerate().filter_map(|(index, usage)| usage.weak.then_some(index)).collect();
        let mut cursor = 0;
        while cursor < queue.len() {
            let mut edge = heads[queue[cursor]];
            cursor += 1;
            while edge != usize::MAX {
                let (child, next) = edges[edge];
                if !uses[child].weak {
                    uses[child].weak = true;
                    queue.push(child);
                }
                edge = next;
            }
        }
    }

    let order = ranks.map(|ranks| {
        let mut order: Vec<_> = (0..dylibs.len()).collect();
        order.sort_unstable_by_key(|&index| (ranks[index], index));
        order
    });
    // Implicit libraries take their re-exporter's place in lookup, without
    // disturbing load-command ordinals.
    let mut import_ordinal = FxHashMap::default();
    let exports: Vec<Vec<Vec<u8>>> = (dylibs.iter_mut())
        .map(|dylib| {
            // Inlined libraries moved to separate load commands leave this set too.
            dylib.thread_local_exports.retain(|name| dylib.exports.contains(name));
            dylib.thread_local_exports.sort_unstable();
            dylib.thread_local_exports.dedup();
            std::mem::take(&mut dylib.exports)
        })
        .collect();
    // A weak export is only a default: ld resolves a name to a later dylib's
    // strong export in preference, where dyld would otherwise coalesce to the
    // first dylib's copy. `weak_choice` holds names whose chosen dylib
    // exports them weak.
    let weak_exports: Vec<FxHashSet<&[u8]>> =
        dylibs.iter().map(|dylib| dylib.weak_exports.iter().map(Vec::as_slice).collect()).collect();
    let mut weak_choice: FxHashSet<NameId> = FxHashSet::default();
    for position in 0..exports.len() {
        let index = order.as_ref().map_or(position, |order| order[position]);
        let exports = &exports[index];
        let ordinal = DylibOrdinal::from_load_command_index_unchecked(index);
        let weak = &weak_exports[index];
        for name in exports {
            let id = names.intern_unchecked(name);
            let is_weak = !weak.is_empty() && weak.contains(name.as_slice());
            match import_ordinal.entry(id) {
                std::collections::hash_map::Entry::Vacant(slot) => {
                    slot.insert(ordinal);
                    if is_weak {
                        weak_choice.insert(id);
                    }
                }
                std::collections::hash_map::Entry::Occupied(mut slot) => {
                    if !is_weak && weak_choice.remove(&id) {
                        slot.insert(ordinal);
                    }
                }
            }
        }
    }
    let loader = DylibOrdinal::from_raw(i64::from(bald_macho_types::BIND_SPECIAL_DYLIB_MAIN_EXECUTABLE));
    for name in loader_exports {
        import_ordinal.insert(names.intern_unchecked(name), loader);
    }
    let flat = DylibOrdinal::from_raw(i64::from(bald_macho_types::BIND_SPECIAL_DYLIB_FLAT_LOOKUP));
    for name in dynamic_lookup {
        import_ordinal.entry(names.intern_unchecked(name.as_bytes())).or_insert(flat);
    }
    Plan { dylibs, uses, previous, import_ordinal }
}

/// `-flat_namespace`: dyld finds every import by name in all images, so
/// each binds with the flat-lookup ordinal, whichever dylib exports it.
pub fn flatten(import_ordinal: &mut FxHashMap<NameId, DylibOrdinal>) {
    let flat = DylibOrdinal::from_raw(i64::from(bald_macho_types::BIND_SPECIAL_DYLIB_FLAT_LOOKUP));
    import_ordinal.values_mut().for_each(|ordinal| *ordinal = flat);
}

/// The indices of the dylibs none of `imports` comes from.
pub fn unused<'a>(
    count: usize,
    imports: impl IntoIterator<Item = &'a NameId>,
    import_ordinal: &FxHashMap<NameId, DylibOrdinal>,
) -> Vec<usize> {
    let used: FxHashSet<i64> =
        (imports.into_iter()).filter_map(|name| import_ordinal.get(name).map(|ordinal| ordinal.raw())).collect();
    (0..count).filter(|index| !used.contains(&(*index as i64 + 1))).collect()
}

/// A referenced previous provider fulfils its parent's explicit linkage.
pub fn fulfil_previous<'a>(
    previous: &[bald_macho_types::PreviousDylib],
    imports: impl Iterator<Item = &'a NameId>,
    import_ordinal: &FxHashMap<NameId, DylibOrdinal>,
    names: &NameTable,
    uses: &mut [DylibUse],
) {
    if previous.is_empty() {
        return;
    }
    let imported: FxHashSet<_> = imports.copied().collect();
    for edge in previous {
        if edge.symbols.iter().any(|symbol| {
            names.find(symbol).is_some_and(|id| {
                imported.contains(&id)
                    && import_ordinal.get(&id).is_some_and(|ordinal| ordinal.raw() == edge.provider as i64 + 1)
            })
        }) {
            uses[edge.parent].autolinked = true;
        }
    }
}

/// Drop the `unused` dylibs that are neither needed nor re-exported, of
/// all of them (`-dead_strip_dylibs`) or else just the auto-linked ones,
/// renumbering the ordinals of the rest. Apple `ld` keeps libSystem
/// regardless: its initializers set up the process. Returns the weak export
/// names of removed libraries so native overrides survive reexport stripping.
pub fn strip(
    unused: &[usize],
    all: bool,
    dylibs: &mut Vec<MachoDylib>,
    uses: &mut Vec<DylibUse>,
    import_ordinal: &mut FxHashMap<NameId, DylibOrdinal>,
) -> Vec<Vec<u8>> {
    let dropped: Vec<bool> = (0..dylibs.len())
        .map(|index| {
            let dylib_use = uses.get(index).copied().unwrap_or_default();
            unused.contains(&index)
                && (all || dylib_use.autolinked || dylibs[index].dead_strippable)
                && !dylib_use.needed
                && !dylib_use.reexport
                && dylibs[index].install_name != "/usr/lib/libSystem.B.dylib"
        })
        .collect();
    if !dropped.contains(&true) {
        return Vec::new();
    }
    // Each kept dylib's new load-command index.
    let mut renumbered = Vec::with_capacity(dropped.len());
    let mut next = 0;
    for &drop in &dropped {
        renumbered.push((!drop).then_some(next));
        next += usize::from(!drop);
    }
    import_ordinal.retain(|_, ordinal| {
        if ordinal.raw() <= 0 {
            return true;
        }
        let index = usize::try_from(ordinal.raw() - 1).expect("dylib ordinals start at 1");
        match renumbered.get(index).copied().flatten() {
            Some(new) => {
                *ordinal = DylibOrdinal::from_load_command_index_unchecked(new);
                true
            }
            None => false,
        }
    });
    let mut removed_weak = Vec::new();
    let mut kept = dropped.iter().map(|&drop| !drop);
    dylibs.retain_mut(|dylib| {
        let keep = kept.next() == Some(true);
        if !keep {
            removed_weak.append(&mut dylib.weak_exports);
        }
        keep
    });
    let mut kept = dropped.iter().map(|&drop| !drop);
    uses.retain(|_| kept.next() == Some(true));
    removed_weak
}

/// Load weakly each dylib everything imported from which is a weak import,
/// as Apple `ld` does: an image that can do without all of a library's
/// symbols can launch without the library.
pub fn weaken_optional<'a>(
    uses: &mut [DylibUse],
    imports: impl IntoIterator<Item = &'a NameId>,
    import_ordinal: &FxHashMap<NameId, DylibOrdinal>,
    weak_imports: &FxHashSet<NameId>,
) {
    // Per dylib: whether it has an import, and whether one is strong.
    let mut imported = vec![(false, false); uses.len()];
    for name in imports {
        let Some(ordinal) = import_ordinal.get(name).filter(|ordinal| ordinal.raw() > 0) else {
            continue;
        };
        if let Some(entry) = imported.get_mut(ordinal.raw() as usize - 1) {
            entry.0 = true;
            entry.1 |= !weak_imports.contains(name);
        }
    }
    for (dylib_use, (any, strong)) in uses.iter_mut().zip(imported) {
        dylib_use.optional = !dylib_use.weak && any && !strong;
        dylib_use.weak |= dylib_use.optional;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_on_a_repeated_library_apply_to_its_one_load_command() {
        let dylib = || MachoDylib {
            app_extension_unsafe: false,
            warnings: Vec::new(),
            dead_strippable: false,
            thread_local_exports: Vec::new(),
            install_name: "/S/L/F/Foo.framework/Foo".into(),
            exports: Vec::new(),
            weak_exports: Vec::new(),
            reexported: Vec::new(),
            compatibility_version: 0x1_0000,
            current_version: 0x1_0000,
            own_exports: 0,
            inlined: Vec::new(),
            allowable_clients: Vec::new(),
        };
        let weak = DylibUse { weak: true, ..DylibUse::default() };
        let mut names = NameTable::default();
        let plan = plan(vec![dylib(), dylib()], &[DylibUse::default(), weak], (&[], &[]), &mut names);
        assert_eq!(plan.dylibs.len(), 1);
        assert!(plan.uses[0].weak);
    }
    #[test]
    fn duplicate_requests_accumulate_policy_in_every_order_and_keep_distinct_installs() {
        let dylib = |install: &str| MachoDylib {
            app_extension_unsafe: false,
            warnings: Vec::new(),
            dead_strippable: false,
            thread_local_exports: Vec::new(),
            install_name: install.into(),
            exports: vec![b"_value".to_vec()],
            weak_exports: Vec::new(),
            reexported: Vec::new(),
            compatibility_version: 0x1_0000,
            current_version: 0x1_0000,
            own_exports: 1,
            inlined: Vec::new(),
            allowable_clients: Vec::new(),
        };
        for bits in 0..32 {
            for reverse in [false, true] {
                let requested = DylibUse {
                    weak: bits & 1 != 0,
                    needed: bits & 2 != 0,
                    reexport: bits & 4 != 0,
                    upward: bits & 8 != 0,
                    autolinked: bits & 16 != 0,
                    ..DylibUse::default()
                };
                let auto = DylibUse { autolinked: true, ..DylibUse::default() };
                let uses = if reverse { [requested, auto] } else { [auto, requested] };
                let mut names = NameTable::default();
                let mut second = dylib("/one");
                second.exports = vec![b"_other".to_vec()];
                let mut result = plan(
                    vec![dylib("/one"), second, dylib("/two")],
                    &[uses[0], uses[1], DylibUse::default()],
                    (&[], &[]),
                    &mut names,
                );
                assert_eq!(result.dylibs.len(), 2);
                assert!(names.find(b"_other").is_some());
                let kept = result.uses[0];
                assert_eq!(
                    (kept.weak, kept.needed, kept.reexport, kept.upward, kept.autolinked),
                    (requested.weak, requested.needed, requested.reexport, requested.upward, requested.autolinked)
                );
                let value = names.find(b"_value").unwrap();
                assert_eq!(result.import_ordinal[&value].raw(), 1);
                strip(&[0, 1], true, &mut result.dylibs, &mut result.uses, &mut result.import_ordinal);
                assert_eq!(result.dylibs.len(), usize::from(requested.needed || requested.reexport));
            }
        }
    }

    #[test]
    fn duplicate_parent_options_reach_reexports_without_weakening_other_libraries() {
        for weak in [false, true] {
            for reverse in [false, true] {
                let dylib = |install: &str| MachoDylib { install_name: install.into(), ..Default::default() };
                let weak_use = DylibUse { weak, ..Default::default() };
                let parent_uses =
                    if reverse { [weak_use, DylibUse::default()] } else { [DylibUse::default(), weak_use] };
                let inherited =
                    |parent| DylibUse { autolinked: true, reexport_parent: Some(parent), ..Default::default() };
                let mut names = NameTable::default();
                let result = plan(
                    vec![
                        dylib("/ui"),
                        dylib("/other"),
                        dylib("/ui"),
                        dylib("/render"),
                        dylib("/deep"),
                        dylib("/render"),
                    ],
                    &[parent_uses[0], DylibUse::default(), parent_uses[1], inherited(0), inherited(3), inherited(2)],
                    (&[], &[]),
                    &mut names,
                );
                assert_eq!(result.dylibs.len(), 4);
                assert_eq!(result.uses.iter().map(|usage| usage.weak).collect::<Vec<_>>(), [weak, false, weak, weak]);
            }
        }
    }
}

#[cfg(test)]
mod removed_metadata_tests {
    use super::*;
    #[test]
    fn stripping_returns_only_removed_weak_exports() {
        let mut dylibs = vec![
            MachoDylib {
                install_name: "/public/weak".into(),
                weak_exports: vec![b"_removed".to_vec()],
                ..Default::default()
            },
            MachoDylib {
                install_name: "/direct/weak".into(),
                weak_exports: vec![b"_kept".to_vec()],
                ..Default::default()
            },
        ];
        let mut uses = vec![DylibUse { autolinked: true, ..Default::default() }, DylibUse::default()];
        let removed = strip(&[0, 1], false, &mut dylibs, &mut uses, &mut FxHashMap::default());
        assert_eq!(removed, [b"_removed".to_vec()]);
        assert_eq!(dylibs.len(), 1);
        assert_eq!(dylibs[0].weak_exports, [b"_kept".to_vec()]);
    }
}
