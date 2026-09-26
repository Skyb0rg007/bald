//! Which dylibs an image loads, how, and which one each import comes from.

use bald_macho_core::DylibUse;
use bald_macho_dylib::MachoDylib;
use bald_macho_ids::DylibOrdinal;
use bald_macho_names::{NameId, NameTable};
use rustc_hash::{FxHashMap, FxHashSet};

pub struct Plan {
    pub dylibs: Vec<MachoDylib>,
    pub uses: Vec<DylibUse>,
    pub import_ordinal: FxHashMap<NameId, DylibOrdinal>,
}

/// A `-bundle_loader` executable's exports bind to it, after any dylib's.
/// `dynamic_lookup` names (`-U`) nothing exports are left for dyld to find
/// by flat lookup, as `-undefined dynamic_lookup` leaves every name.
pub fn plan(
    mut dylibs: Vec<MachoDylib>,
    input_uses: &[DylibUse],
    (loader_exports, dynamic_lookup): (&[Vec<u8>], &[String]),
    names: &mut NameTable,
) -> Plan {
    let mut uses = Vec::with_capacity(dylibs.len());
    let mut seen = FxHashSet::default();
    let mut input_index = 0;
    dylibs.retain(|dylib| {
        let keep = seen.insert(dylib.install_name.clone());
        if keep {
            uses.push(input_uses.get(input_index).copied().unwrap_or_default());
        }
        input_index += 1;
        keep
    });

    let mut import_ordinal = FxHashMap::default();
    for (index, dylib) in dylibs.iter_mut().enumerate() {
        for name in std::mem::take(&mut dylib.exports) {
            import_ordinal
                .entry(names.intern_unchecked(&name))
                .or_insert(DylibOrdinal::from_load_command_index_unchecked(index));
        }
    }
    let loader = DylibOrdinal::from_raw(i64::from(bald_macho::BIND_SPECIAL_DYLIB_MAIN_EXECUTABLE));
    for name in loader_exports {
        import_ordinal
            .entry(names.intern_unchecked(name))
            .or_insert(loader);
    }
    let flat = DylibOrdinal::from_raw(i64::from(bald_macho::BIND_SPECIAL_DYLIB_FLAT_LOOKUP));
    for name in dynamic_lookup {
        import_ordinal
            .entry(names.intern_unchecked(name.as_bytes()))
            .or_insert(flat);
    }
    Plan {
        dylibs,
        uses,
        import_ordinal,
    }
}

/// The indices of the dylibs none of `imports` comes from.
pub fn unused<'a>(
    count: usize,
    imports: impl IntoIterator<Item = &'a NameId>,
    import_ordinal: &FxHashMap<NameId, DylibOrdinal>,
) -> Vec<usize> {
    let used: FxHashSet<i64> = (imports.into_iter())
        .filter_map(|name| import_ordinal.get(name).map(|ordinal| ordinal.raw()))
        .collect();
    (0..count)
        .filter(|index| !used.contains(&(*index as i64 + 1)))
        .collect()
}

/// `-dead_strip_dylibs`: drop the `unused` dylibs that are neither needed
/// nor re-exported, renumbering the ordinals of the rest. Apple `ld` keeps
/// libSystem regardless: its initializers set up the process.
pub fn strip(
    unused: &[usize],
    dylibs: &mut Vec<MachoDylib>,
    uses: &mut Vec<DylibUse>,
    import_ordinal: &mut FxHashMap<NameId, DylibOrdinal>,
) {
    let dropped: Vec<bool> = (0..dylibs.len())
        .map(|index| {
            unused.contains(&index)
                && !uses
                    .get(index)
                    .is_some_and(|dylib_use| dylib_use.needed || dylib_use.reexport)
                && dylibs[index].install_name != "/usr/lib/libSystem.B.dylib"
        })
        .collect();
    if !dropped.contains(&true) {
        return;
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
    let mut kept = dropped.iter().map(|&drop| !drop);
    dylibs.retain(|_| kept.next() == Some(true));
    let mut kept = dropped.iter().map(|&drop| !drop);
    uses.retain(|_| kept.next() == Some(true));
}
