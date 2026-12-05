//! Driver-specific PLT allocation order, after relocation demand is known.
use bald_input_types::{FileRef, GlobalId};
use bald_resolve_types::{Definition, Resolution};
pub fn ranks(
    resolution: &Resolution<'_>,
    lld: bool,
    imports: usize,
    demands: &[bald_reloc_scan::ScanResult],
) -> Option<Vec<usize>> {
    (lld && (imports > 1 || demands.iter().map(|s| s.ifunc_targets.len()).sum::<usize>() > 1))
        .then(|| symbol_ranks(resolution))
}
fn symbol_ranks(resolution: &Resolution<'_>) -> Vec<usize> {
    if !resolution.lld_symbol_ranks.is_empty() {
        return resolution.lld_symbol_ranks.clone();
    }
    file_ranks(resolution)
}
/// Each global's first appearance in input order: lld's insertion order
/// without its archive and shared-library insertion points.
pub fn file_ranks(resolution: &Resolution<'_>) -> Vec<usize> {
    let listed: usize = resolution.file_globals.iter().map(|globals| globals.len()).sum();
    if listed >= PARALLEL_RANKS && resolution.file_globals.len() > 1 {
        return file_ranks_parallel(resolution);
    }
    file_ranks_serial(resolution)
}
fn file_ranks_serial(resolution: &Resolution<'_>) -> Vec<usize> {
    let mut ranks = vec![usize::MAX; resolution.globals.len()];
    let mut next = 0;
    for globals in &resolution.file_globals {
        for id in globals.iter() {
            if ranks[id.index()] == usize::MAX {
                ranks[id.index()] = next;
                next += 1;
            }
        }
    }
    ranks
}
/// Listed globals before ranking is worth several threads.
const PARALLEL_RANKS: usize = 1 << 18;
/// [`file_ranks`] on all workers: each global's first (file, position),
/// then each file's first appearances ranked after every earlier file's.
fn file_ranks_parallel(resolution: &Resolution<'_>) -> Vec<usize> {
    use rayon::prelude::*;
    use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
    // A global's first mention as its position among all files' listed
    // globals: 4 bytes per global instead of 8 (Zed lists 9M).
    let mut bases = Vec::with_capacity(resolution.file_globals.len());
    let mut listed = 0usize;
    for globals in &resolution.file_globals {
        bases.push(listed);
        listed += globals.len();
    }
    if u32::try_from(listed).is_err() {
        return file_ranks_serial(resolution);
    }
    let point = |file: usize, position: usize| (bases[file] + position) as u32;
    let first: Vec<AtomicU32> =
        (0..resolution.globals.len()).into_par_iter().map(|_| AtomicU32::new(u32::MAX)).collect();
    resolution.file_globals.par_iter().enumerate().for_each(|(file, globals)| {
        for (position, id) in globals.iter().enumerate() {
            let here = point(file, position);
            let slot = &first[id.index()];
            if here < slot.load(Relaxed) {
                slot.fetch_min(here, Relaxed);
            }
        }
    });
    let owns = |file: usize, position: usize, id: &GlobalId| first[id.index()].load(Relaxed) == point(file, position);
    let counts: Vec<usize> = (resolution.file_globals.par_iter().enumerate())
        .map(|(file, globals)| globals.iter().enumerate().filter(|&(position, id)| owns(file, position, id)).count())
        .collect();
    let starts: Vec<usize> =
        counts.iter().scan(0, |next, &count| Some(std::mem::replace(next, *next + count))).collect();
    let ranks: Vec<AtomicU32> =
        (0..resolution.globals.len()).into_par_iter().map(|_| AtomicU32::new(u32::MAX)).collect();
    resolution.file_globals.par_iter().enumerate().for_each(|(file, globals)| {
        let mut next = starts[file];
        for (position, id) in globals.iter().enumerate() {
            if owns(file, position, id) {
                ranks[id.index()].store(next as u32, Relaxed);
                next += 1;
            }
        }
    });
    ranks
        .into_par_iter()
        .map(|rank| match rank.into_inner() {
            u32::MAX => usize::MAX,
            rank => rank as usize,
        })
        .collect()
}
pub fn gnu_ifuncs_last(files: &[FileRef<'_>], resolution: &Resolution<'_>, import_order: &mut [GlobalId]) {
    import_order.sort_by_key(|id| match resolution.globals[id.index()].def {
        Definition::Section(origin) => {
            files[origin.file.index()].symbols[origin.sym.index()].sym_type() == bald_elf_types::STT_GNU_IFUNC
        }
        Definition::LinkerDefined => {
            resolution.script_symbol(*id).is_some_and(|s| s.sym_type == bald_elf_types::STT_GNU_IFUNC)
        }
        Definition::Common { .. }
        | Definition::Absolute { .. }
        | Definition::WeakUndef
        | Definition::DeferredUndef
        | Definition::Dynamic { .. }
        | Definition::DiscardedCommon { .. } => false,
    });
}
pub fn iplt(iplt: &mut bald_layout_types::IpltTable, ranks: &[usize]) {
    iplt.keys.sort_by_key(|target| match target {
        bald_got_types::GotTarget::Global(id) => (0, ranks.get(id.index()).copied().unwrap_or(usize::MAX), 0),
        bald_got_types::GotTarget::Local(file, sym) => (1, file.index(), sym.index()),
    });
    for (index, target) in iplt.keys.iter().enumerate() {
        iplt.slots.insert(*target, bald_layout_types::IpltSlotId::try_from_usize(index).unwrap());
    }
}
/// Without lld's insertion ranks, bind imported IFUNCs after every other
/// import: a resolver that calls back into this output then finds it bound.
pub fn imported_ifuncs_last(
    dsos: &[bald_dynamic::SharedObject],
    resolution: &Resolution<'_>,
    import_order: &mut [GlobalId],
) {
    // A stable sort on this flag is a stable partition. Each flag is a
    // library hash lookup: evaluate it once per import, in parallel.
    if !dsos.iter().any(|dso| dso.has_ifunc_definitions) {
        return;
    }
    use rayon::prelude::*;
    let deferred: Vec<bool> = import_order.par_iter().map(|&id| imported_ifunc(dsos, resolution, id)).collect();
    if !deferred.contains(&true) {
        return;
    }
    let mut tail = Vec::new();
    let mut kept = 0;
    for (index, &defer) in deferred.iter().enumerate() {
        let id = import_order[index];
        if defer {
            tail.push(id);
        } else {
            import_order[kept] = id;
            kept += 1;
        }
    }
    import_order[kept..].copy_from_slice(&tail);
}

/// Whether global `id` binds to a shared library's IFUNC definition.
fn imported_ifunc(dsos: &[bald_dynamic::SharedObject], resolution: &Resolution<'_>, id: GlobalId) -> bool {
    let global = &resolution.globals[id.index()];
    let bald_resolve_types::Definition::Dynamic { source, .. } = global.def else {
        return false;
    };
    // Import types normalize IFUNC to FUNC; the chosen provider keeps it.
    (source.dso().and_then(|dso| dsos.get(dso.index())))
        .filter(|dso| dso.has_ifunc_definitions)
        .and_then(|dso| dso.definition(global.name()))
        .is_some_and(|symbol| symbol.sym_type == bald_elf_types::STT_GNU_IFUNC)
}

/// Order a dynamic symbol table by dense insertion ranks. The file-order
/// fallback must retain the loader-safety rule for imported IFUNCs: relocation
/// sorting by dynsym index must not run their resolvers before ordinary GOTs.
pub fn dynsyms(
    order: &mut [GlobalId],
    ranks: &[usize],
    dsos: &[bald_dynamic::SharedObject],
    resolution: &Resolution<'_>,
) {
    let fallback = resolution.lld_symbol_ranks.is_empty();
    ranked(order, ranks, |id| fallback && imported_ifunc(dsos, resolution, id));
}

fn ranked(order: &mut [GlobalId], ranks: &[usize], defer: impl Fn(GlobalId) -> bool) {
    let mut ranked = vec![None; ranks.len()];
    let mut tail = Vec::new();
    let mut deferred = Vec::new();
    for &id in order.iter() {
        if defer(id) {
            deferred.push(id);
            continue;
        }
        match ranks.get(id.index()).copied() {
            Some(rank) if rank < ranked.len() => ranked[rank] = Some(id),
            _ => tail.push(id),
        }
    }
    for (destination, id) in order.iter_mut().zip(ranked.into_iter().flatten().chain(tail).chain(deferred)) {
        *destination = id;
    }
}

#[cfg(test)]
mod tests {
    use super::ranked;
    use bald_input_types::GlobalId;

    #[test]
    fn fallback_keeps_ifuncs_after_ranked_and_unranked_exports() {
        let ids = [0, 1, 2, 3, 4].map(GlobalId::from_usize_unchecked);
        let ranks = [1, 0, 3, 2, usize::MAX];
        let mut order = ids;
        ranked(&mut order, &ranks, |id| id == ids[1]);
        assert_eq!(order, [ids[0], ids[3], ids[2], ids[4], ids[1]]);
        // Full insertion ranks keep their own order, including IFUNCs.
        ranked(&mut order, &ranks, |_| false);
        assert_eq!(order, [ids[1], ids[0], ids[3], ids[2], ids[4]]);
    }
}
