use anyhow::Result;
use bald_args_elf::HashStyle;
use bald_input_types::{DynamicSymbolId, GlobalId};
use bald_layout_dyn_common::{dynamic_symbol_hashes, split_symver};
use bald_layout_types::{CopyRelocation, DynStringOffset, DynamicSymbolHash, DynsymMap, GlobalSet};
use bald_parallel_write::{UninitVec, prefetch_read};
use bald_resolve_types::Resolution;
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
pub(super) struct BuiltSymbols {
    pub dynsyms: Vec<GlobalId>,
    pub hashes: Vec<DynamicSymbolHash>,
    pub map: DynsymMap,
    pub dynstr: Vec<u8>,
    pub name_offsets: Vec<DynStringOffset>,
    pub canonical_dynsyms: u32,
    pub unhashed_exports: usize,
    pub cached_hashes: bool,
}
#[derive(Clone, Copy)]
pub(super) struct DynsymPolicy {
    pub lld: bool,
    pub shared: bool,
    pub export_dynamic: bool,
    pub hash_style: HashStyle,
}
pub(super) struct DynsymInputs<'a> {
    pub copies: &'a [CopyRelocation],
    pub exports: &'a [GlobalId],
    pub canonical_plts: &'a GlobalSet,
    pub import_order: &'a [GlobalId],
    pub participating_naked: &'a [GlobalId],
    pub explicit_versions: &'a FxHashMap<GlobalId, (Vec<u8>, bool)>,
}
pub(super) fn build(
    dynstr: Vec<u8>,
    resolution: &Resolution,
    policy: DynsymPolicy,
    inputs: DynsymInputs<'_>,
) -> Result<BuiltSymbols> {
    let exports = inputs.exports;
    let copy_set: FxHashSet<GlobalId> = inputs.copies.iter().map(|copy| copy.global).collect();
    let export_set = GlobalSet::from_bounded_slice(exports, resolution.globals.len());
    let mut undefined_imports = Vec::new();
    let mut canonical_imports = Vec::new();
    for &global in inputs.import_order {
        if copy_set.contains(&global) || export_set.contains(&global) {
            continue;
        }
        if inputs.canonical_plts.contains(&global) {
            canonical_imports.push(global);
        } else {
            undefined_imports.push(global);
        }
    }
    bald_dso_selection_policy::symbol_count(&[
        undefined_imports.len(),
        canonical_imports.len(),
        inputs.copies.len(),
        exports.len(),
        inputs.participating_naked.len(),
    ])?;
    let undefined_tls = |id: &GlobalId| bald_dso_selection_policy::unhashed_tls(&resolution.globals[id.index()]);
    let unhashed_exports =
        if policy.shared || policy.lld { 0 } else { exports.iter().filter(|id| undefined_tls(id)).count() };
    let hashed = |id: &GlobalId| unhashed_exports == 0 || !undefined_tls(id);
    let canonical_dynsyms = canonical_imports.len() as u32;
    let tls_exports = inputs.exports.iter().copied().filter(undefined_tls).take(unhashed_exports);
    let mut order: Vec<GlobalId> = undefined_imports
        .iter()
        .copied()
        .chain(tls_exports)
        .chain(canonical_imports)
        .chain(inputs.copies.iter().map(|copy| copy.global))
        .chain(exports.iter().copied().filter(hashed))
        .collect();
    let sysv_order = policy.lld && matches!(policy.hash_style, HashStyle::Sysv);
    let participating = if sysv_order {
        order.extend_from_slice(inputs.participating_naked);
        &[][..]
    } else {
        inputs.participating_naked
    };
    // SysV-hashed tables keep insertion order: relocations sort by symbol.
    let file_ranks;
    let ranks: &[usize] = if !resolution.lld_symbol_ranks.is_empty() || !sysv_order {
        &resolution.lld_symbol_ranks
    } else {
        file_ranks = bald_layout_import_flags::order::file_ranks(resolution);
        &file_ranks
    };
    if policy.lld && !ranks.is_empty() {
        let start = if sysv_order { 0 } else { undefined_imports.len() };
        // Dense insertion ranks permit a linear reorder even for huge export tables.
        let mut ranked = vec![None; ranks.len()];
        let mut tail = Vec::new();
        for &id in &order[start..] {
            match ranks.get(id.index()).copied() {
                Some(rank) if rank < ranked.len() => ranked[rank] = Some(id),
                _ => tail.push(id),
            }
        }
        for (destination, id) in order[start..].iter_mut().zip(ranked.into_iter().flatten().chain(tail)) {
            *destination = id;
        }
    }
    let cached_hashes =
        bald_performance_policy::symbols::PRODUCTION.cache_dynsym_hashes(inputs.copies.len(), exports.len());
    let mut symbols = BuiltSymbols {
        dynsyms: Vec::new(),
        hashes: Vec::new(),
        map: DynsymMap::default(),
        dynstr,
        name_offsets: Vec::new(),
        canonical_dynsyms,
        unhashed_exports,
        cached_hashes,
    };
    if cached_hashes {
        build_large(
            &mut symbols,
            resolution,
            policy,
            inputs.explicit_versions,
            if policy.lld { 0 } else { exports.len() - unhashed_exports },
            participating,
            order,
        )?;
    } else {
        build_small(&mut symbols, resolution, participating, order)?;
    }
    insert_participating(
        &mut symbols,
        resolution,
        participating,
        undefined_imports.len(),
        policy.hash_style,
        cached_hashes,
    );
    Ok(symbols)
}
fn build_large(
    symbols: &mut BuiltSymbols,
    resolution: &Resolution,
    policy: DynsymPolicy,
    explicit_versions: &FxHashMap<GlobalId, (Vec<u8>, bool)>,
    export_count: usize,
    participating: &[GlobalId],
    order: Vec<GlobalId>,
) -> Result<()> {
    symbols.map.make_dense(resolution.globals.len());
    let names: Vec<&[u8]> = if (policy.shared || policy.export_dynamic) && explicit_versions.is_empty() {
        let export_start = order.len() - export_count;
        let (prefix, exports) = order.split_at(export_start);
        prefix
            .par_iter()
            .map(|&global| split_symver(resolution.globals[global.index()].name).0)
            .chain(exports.par_iter().map(|&global| {
                let name = resolution.globals[global.index()].name;
                debug_assert!(!name.contains(&b'@'));
                name
            }))
            .collect()
    } else {
        order.par_iter().map(|&global| split_symver(resolution.globals[global.index()].name).0).collect()
    };
    crate::base::validate_dynstr_growth(
        symbols.dynstr.len(),
        names
            .iter()
            .map(|name| name.len())
            .chain(participating.iter().map(|global| split_symver(resolution.globals[global.index()].name).0.len())),
        "dynamic symbol",
    )?;
    let mut offsets = Vec::with_capacity(names.len());
    let mut next = symbols.dynstr.len();
    for name in &names {
        offsets.push(DynStringOffset::from_usize_unchecked(next));
        next += name.len() + 1;
    }
    let start = symbols.dynstr.len();
    symbols.dynstr.reserve(next - start + (64 << 10));
    let base = symbols.dynstr.as_mut_ptr() as usize;
    const RUN: usize = 4096;
    const AHEAD: usize = 8;
    let mut hashes = UninitVec::<DynamicSymbolHash>::new(names.len());
    let hashes_out = hashes.writer();
    names.par_chunks(RUN).zip(offsets.par_chunks(RUN)).enumerate().for_each(|(run, (names, offsets))| {
        for (index, (&name, &offset)) in names.iter().zip(offsets).enumerate() {
            if let Some(ahead) = names.get(index + AHEAD) {
                prefetch_read(*ahead);
            }
            // SAFETY: prefix sums give distinct reserved ranges; runs partition hash slots.
            unsafe {
                let destination = (base as *mut u8).add(offset.index());
                std::ptr::copy_nonoverlapping(name.as_ptr(), destination, name.len());
                destination.add(name.len()).write(0);
                hashes_out.write(run * RUN + index, dynamic_symbol_hashes(name, policy.hash_style).into());
            }
        }
    });
    // SAFETY: every slot was written above.
    symbols.hashes = unsafe { hashes.assume_init() };
    // SAFETY: every byte of `start..next` was written above.
    unsafe { symbols.dynstr.set_len(next) };
    let first_index = symbols.dynsyms.len() as u32 + 1;
    for (index, &global) in order.iter().enumerate() {
        symbols.map.insert(global, DynamicSymbolId::from_u32(first_index + index as u32));
    }
    symbols.dynsyms = order;
    symbols.name_offsets = offsets;
    Ok(())
}
fn build_small(
    symbols: &mut BuiltSymbols,
    resolution: &Resolution,
    participating: &[GlobalId],
    order: Vec<GlobalId>,
) -> Result<()> {
    crate::base::validate_dynstr_growth(
        symbols.dynstr.len(),
        order.iter().chain(participating).map(|global| split_symver(resolution.globals[global.index()].name).0.len()),
        "dynamic symbol",
    )?;
    symbols.dynsyms.reserve(order.len());
    symbols.name_offsets.reserve(order.len());
    reserve_map(&mut symbols.map, order.len(), resolution.globals.len());
    for global in order {
        let index = symbols.dynsyms.len() as u32 + 1;
        symbols.map.insert(global, DynamicSymbolId::from_u32(index));
        symbols.dynsyms.push(global);
        symbols.name_offsets.push(DynStringOffset::from_usize_unchecked(symbols.dynstr.len()));
        let base = split_symver(resolution.globals[global.index()].name).0;
        symbols.dynstr.extend_from_slice(base);
        symbols.dynstr.push(0);
    }
    Ok(())
}
fn insert_participating(
    symbols: &mut BuiltSymbols,
    resolution: &Resolution,
    participating: &[GlobalId],
    insertion: usize,
    hash_style: HashStyle,
    cached_hashes: bool,
) {
    if participating.is_empty() {
        return;
    }
    let mut name_offsets = Vec::with_capacity(participating.len());
    let mut hashes = Vec::with_capacity(participating.len());
    for &global in participating {
        let name = split_symver(resolution.globals[global.index()].name).0;
        name_offsets.push(DynStringOffset::from_usize_unchecked(symbols.dynstr.len()));
        if cached_hashes {
            hashes.push(dynamic_symbol_hashes(name, hash_style).into());
        }
        symbols.dynstr.extend_from_slice(name);
        symbols.dynstr.push(0);
    }
    symbols.dynsyms.splice(insertion..insertion, participating.iter().copied());
    symbols.name_offsets.splice(insertion..insertion, name_offsets);
    if cached_hashes {
        symbols.hashes.splice(insertion..insertion, hashes);
    }
    symbols.map = DynsymMap::default();
    if cached_hashes {
        symbols.map.make_dense(resolution.globals.len());
    } else {
        reserve_map(&mut symbols.map, symbols.dynsyms.len(), resolution.globals.len());
    }
    for (index, &global) in symbols.dynsyms.iter().enumerate() {
        symbols.map.insert(global, DynamicSymbolId::from_u32(index as u32 + 1));
    }
}

/// Dense symbol IDs use four bytes per global instead of a hashed key/value.
/// Keep sparse global namespaces and tiny tables on their existing path.
fn reserve_map(map: &mut DynsymMap, entries: usize, globals: usize) {
    if entries >= 64 && globals <= entries.saturating_mul(2) {
        map.make_dense(globals);
    } else {
        map.reserve(entries);
    }
}

#[cfg(test)]
mod tests {
    use super::reserve_map;
    use bald_input_types::{DynamicSymbolId, GlobalId};
    use bald_layout_types::DynsymMap;

    #[test]
    fn dense_and_sparse_symbol_maps_preserve_ids_holes_and_replacements() {
        for count in [63, 64, 65] {
            for globals in [count * 2, count * 2 + 1, count * 16] {
                let mut indexed = DynsymMap::default();
                reserve_map(&mut indexed, count, globals);
                let mut hashed = DynsymMap::default();
                for index in (0..count).rev().chain([0, count - 1]) {
                    let global = GlobalId::from_usize_unchecked(index * 2);
                    let dynamic = DynamicSymbolId::from_u32(index as u32 + 7);
                    indexed.insert(global, dynamic);
                    hashed.insert(global, dynamic);
                }
                for index in 0..globals {
                    let global = GlobalId::from_usize_unchecked(index);
                    assert_eq!(indexed.get(global), hashed.get(global));
                    if hashed.get(global).is_some() {
                        assert_eq!(indexed.index(global), hashed.index(global));
                    }
                }
                assert_eq!(matches!(indexed, DynsymMap::Dense(_)), count >= 64 && globals <= count * 2);
            }
        }
    }
}
