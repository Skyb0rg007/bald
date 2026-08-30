use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

use bald_args_elf::HashStyle;
use bald_input_types::{DynamicSymbolId, GlobalId};
use bald_layout_dyn_common::{dynamic_symbol_hashes, split_symver};
use bald_layout_types::{CopyRelocation, DynStringOffset, DynamicSymbolHash, DynsymMap, GlobalSet};
use bald_resolve_types::Resolution;

pub(super) struct BuiltSymbols {
    pub dynsyms: Vec<GlobalId>,
    pub hashes: Vec<DynamicSymbolHash>,
    pub map: DynsymMap,
    pub dynstr: Vec<u8>,
    pub name_offsets: Vec<DynStringOffset>,
    pub canonical_dynsyms: u32,
    pub cached_hashes: bool,
}

#[derive(Clone, Copy)]
pub(super) struct DynsymPolicy {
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
) -> BuiltSymbols {
    let copy_set: FxHashSet<GlobalId> = inputs.copies.iter().map(|copy| copy.global).collect();
    let export_set = GlobalSet::from_slice(inputs.exports, resolution.globals.len());
    let tail_import = |global: &GlobalId| {
        inputs.canonical_plts.contains(global)
            && !copy_set.contains(global)
            && !export_set.contains(global)
    };
    let undefined_imports: Vec<GlobalId> = inputs
        .import_order
        .iter()
        .copied()
        .filter(|global| {
            !copy_set.contains(global) && !export_set.contains(global) && !tail_import(global)
        })
        .collect();
    let canonical_imports: Vec<GlobalId> = inputs
        .import_order
        .iter()
        .copied()
        .filter(tail_import)
        .collect();
    let canonical_dynsyms = canonical_imports.len() as u32;
    let order: Vec<GlobalId> = undefined_imports
        .iter()
        .copied()
        .chain(canonical_imports)
        .chain(inputs.copies.iter().map(|copy| copy.global))
        .chain(inputs.exports.iter().copied())
        .collect();
    // Large export tables cache hashes and build their multi-MiB dynstr in
    // parallel. Ordinary tables retain the simpler serial path.
    let cached_hashes = bald_performance_policy::symbols::PRODUCTION
        .cache_dynsym_hashes(inputs.copies.len(), inputs.exports.len());
    let mut symbols = BuiltSymbols {
        dynsyms: Vec::new(),
        hashes: Vec::new(),
        map: DynsymMap::default(),
        dynstr,
        name_offsets: Vec::new(),
        canonical_dynsyms,
        cached_hashes,
    };
    if cached_hashes {
        build_large(
            &mut symbols,
            resolution,
            policy,
            inputs.explicit_versions,
            inputs.exports.len(),
            order,
        );
    } else {
        build_small(&mut symbols, resolution, order);
    }
    insert_participating(
        &mut symbols,
        resolution,
        inputs.participating_naked,
        undefined_imports.len(),
        policy.hash_style,
        cached_hashes,
    );
    symbols
}

fn build_large(
    symbols: &mut BuiltSymbols,
    resolution: &Resolution,
    policy: DynsymPolicy,
    explicit_versions: &FxHashMap<GlobalId, (Vec<u8>, bool)>,
    export_count: usize,
    order: Vec<GlobalId>,
) {
    symbols.map.make_dense(resolution.globals.len());
    // Export classification already parsed every `.symver` spelling. With no
    // explicit versions the contiguous export tail therefore needs no rescan.
    let names: Vec<&[u8]> =
        if (policy.shared || policy.export_dynamic) && explicit_versions.is_empty() {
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
            order
                .par_iter()
                .map(|&global| split_symver(resolution.globals[global.index()].name).0)
                .collect()
        };
    let mut offsets = Vec::with_capacity(names.len());
    let mut next = symbols.dynstr.len();
    for name in &names {
        offsets.push(DynStringOffset::from_usize(next));
        next += name.len() + 1;
    }
    // Leave room for DT_NEEDED and version strings so the first small append
    // does not copy the complete multi-MiB table.
    symbols
        .dynstr
        .reserve(next - symbols.dynstr.len() + (64 << 10));
    symbols.dynstr.resize(next, 0);
    let output = bald_parallel_write::SharedMut::new(&mut symbols.dynstr);
    symbols.hashes = names
        .par_iter()
        .zip(offsets.par_iter())
        .map(|(&name, &offset)| {
            // SAFETY: the prefix sum assigned each name a distinct range.
            let destination =
                unsafe { output.range(offset.index()..offset.index() + name.len() + 1) };
            destination[..name.len()].copy_from_slice(name);
            destination[name.len()] = 0;
            dynamic_symbol_hashes(name, policy.hash_style).into()
        })
        .collect();
    let first_index = symbols.dynsyms.len() as u32 + 1;
    for (index, &global) in order.iter().enumerate() {
        symbols.map.insert(
            global,
            DynamicSymbolId::from_u32(first_index + index as u32),
        );
    }
    symbols.dynsyms = order;
    symbols.name_offsets = offsets;
}

fn build_small(symbols: &mut BuiltSymbols, resolution: &Resolution, order: Vec<GlobalId>) {
    symbols.dynsyms.reserve(order.len());
    symbols.name_offsets.reserve(order.len());
    symbols.map.reserve(order.len());
    for global in order {
        let index = symbols.dynsyms.len() as u32 + 1;
        symbols.map.insert(global, DynamicSymbolId::from_u32(index));
        symbols.dynsyms.push(global);
        symbols
            .name_offsets
            .push(DynStringOffset::from_usize(symbols.dynstr.len()));
        let base = split_symver(resolution.globals[global.index()].name).0;
        symbols.dynstr.extend_from_slice(base);
        symbols.dynstr.push(0);
    }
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
        name_offsets.push(DynStringOffset::from_usize(symbols.dynstr.len()));
        if cached_hashes {
            hashes.push(dynamic_symbol_hashes(name, hash_style).into());
        }
        symbols.dynstr.extend_from_slice(name);
        symbols.dynstr.push(0);
    }
    symbols
        .dynsyms
        .splice(insertion..insertion, participating.iter().copied());
    symbols
        .name_offsets
        .splice(insertion..insertion, name_offsets);
    if cached_hashes {
        symbols.hashes.splice(insertion..insertion, hashes);
    }
    symbols.map = DynsymMap::default();
    if cached_hashes {
        symbols.map.make_dense(resolution.globals.len());
    } else {
        symbols.map.reserve(symbols.dynsyms.len());
    }
    for (index, &global) in symbols.dynsyms.iter().enumerate() {
        symbols
            .map
            .insert(global, DynamicSymbolId::from_u32(index as u32 + 1));
    }
}
