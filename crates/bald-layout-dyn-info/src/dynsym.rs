use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

use bald_args_elf::HashStyle;
use bald_input_types::{DynamicSymbolId, GlobalId};
use bald_layout_dyn_common::{dynamic_symbol_hashes, split_symver};
use bald_layout_types::{DynInfo, DynsymMap, GlobalSet};
use bald_resolve_types::Resolution;

pub(super) struct Summary {
    pub canonical_dynsyms: u32,
    pub cached_hashes: bool,
}

#[derive(Clone, Copy)]
pub(super) struct DynsymPolicy {
    pub shared: bool,
    pub export_dynamic: bool,
    pub hash_style: HashStyle,
}

pub(super) fn build(
    info: &mut DynInfo,
    resolution: &Resolution,
    policy: DynsymPolicy,
    import_order: &[GlobalId],
    participating_naked: &[GlobalId],
    explicit_versions: &FxHashMap<u32, (Vec<u8>, bool)>,
) -> Summary {
    let copy_set: FxHashSet<u32> = info.copies.iter().map(|(global, _)| *global).collect();
    let export_set = GlobalSet::from_slice(&info.exports, resolution.globals.len());
    let tail_import = |global: &GlobalId| {
        info.canonical_plts.contains(&global.get())
            && !copy_set.contains(&global.get())
            && !export_set.contains(&global.get())
    };
    let undefined_imports: Vec<GlobalId> = import_order
        .iter()
        .copied()
        .filter(|global| {
            !copy_set.contains(&global.get())
                && !export_set.contains(&global.get())
                && !tail_import(global)
        })
        .collect();
    let canonical_imports: Vec<GlobalId> =
        import_order.iter().copied().filter(tail_import).collect();
    let canonical_dynsyms = canonical_imports.len() as u32;
    let order: Vec<GlobalId> = undefined_imports
        .iter()
        .copied()
        .chain(canonical_imports)
        .chain(
            info.copies
                .iter()
                .map(|(global, _)| GlobalId::from_u32(*global)),
        )
        .chain(info.exports.iter().copied().map(GlobalId::from_u32))
        .collect();
    // Large export tables cache hashes and build their multi-MiB dynstr in
    // parallel. Ordinary tables retain the simpler serial path.
    let cached_hashes = info.copies.len() + info.exports.len() >= 4_096;
    if cached_hashes {
        build_large(info, resolution, policy, explicit_versions, order);
    } else {
        build_small(info, resolution, order);
    }
    insert_participating(
        info,
        resolution,
        participating_naked,
        undefined_imports.len(),
        policy.hash_style,
        cached_hashes,
    );
    Summary {
        canonical_dynsyms,
        cached_hashes,
    }
}

fn build_large(
    info: &mut DynInfo,
    resolution: &Resolution,
    policy: DynsymPolicy,
    explicit_versions: &FxHashMap<u32, (Vec<u8>, bool)>,
    order: Vec<GlobalId>,
) {
    info.dynsym_map.make_dense(resolution.globals.len());
    // Export classification already parsed every `.symver` spelling. With no
    // explicit versions the contiguous export tail therefore needs no rescan.
    let names: Vec<&[u8]> =
        if (policy.shared || policy.export_dynamic) && explicit_versions.is_empty() {
            let export_start = order.len() - info.exports.len();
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
    let mut next = info.dynstr.len();
    for name in &names {
        offsets.push(next as u32);
        next += name.len() + 1;
    }
    // Leave room for DT_NEEDED and version strings so the first small append
    // does not copy the complete multi-MiB table.
    info.dynstr.reserve(next - info.dynstr.len() + (64 << 10));
    info.dynstr.resize(next, 0);
    let output = bald_parallel_write::SharedMut::new(&mut info.dynstr);
    info.dynsym_hashes = names
        .par_iter()
        .zip(offsets.par_iter())
        .map(|(&name, &offset)| {
            // SAFETY: the prefix sum assigned each name a distinct range.
            let destination =
                unsafe { output.range(offset as usize..offset as usize + name.len() + 1) };
            destination[..name.len()].copy_from_slice(name);
            destination[name.len()] = 0;
            dynamic_symbol_hashes(name, policy.hash_style)
        })
        .collect();
    let first_index = info.dynsyms.len() as u32 + 1;
    for (index, &global) in order.iter().enumerate() {
        info.dynsym_map.insert(
            global,
            DynamicSymbolId::from_u32(first_index + index as u32),
        );
    }
    info.dynsyms = order;
    info.dynsym_name_offs = offsets;
}

fn build_small(info: &mut DynInfo, resolution: &Resolution, order: Vec<GlobalId>) {
    info.dynsyms.reserve(order.len());
    info.dynsym_name_offs.reserve(order.len());
    info.dynsym_map.reserve(order.len());
    for global in order {
        let index = info.dynsyms.len() as u32 + 1;
        info.dynsym_map
            .insert(global, DynamicSymbolId::from_u32(index));
        info.dynsyms.push(global);
        info.dynsym_name_offs.push(info.dynstr.len() as u32);
        let base = split_symver(resolution.globals[global.index()].name).0;
        info.dynstr.extend_from_slice(base);
        info.dynstr.push(0);
    }
}

fn insert_participating(
    info: &mut DynInfo,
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
        name_offsets.push(info.dynstr.len() as u32);
        if cached_hashes {
            hashes.push(dynamic_symbol_hashes(name, hash_style));
        }
        info.dynstr.extend_from_slice(name);
        info.dynstr.push(0);
    }
    info.dynsyms
        .splice(insertion..insertion, participating.iter().copied());
    info.dynsym_name_offs
        .splice(insertion..insertion, name_offsets);
    if cached_hashes {
        info.dynsym_hashes.splice(insertion..insertion, hashes);
    }
    info.dynsym_map = DynsymMap::default();
    if cached_hashes {
        info.dynsym_map.make_dense(resolution.globals.len());
    } else {
        info.dynsym_map.reserve(info.dynsyms.len());
    }
    for (index, &global) in info.dynsyms.iter().enumerate() {
        info.dynsym_map
            .insert(global, DynamicSymbolId::from_u32(index as u32 + 1));
    }
}
