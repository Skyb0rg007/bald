use anyhow::{Context, Result};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

use bald_args_elf::HashStyle;
use bald_input_types::{DynamicSymbolId, GlobalId};
use bald_layout_dyn_common::{dynamic_symbol_hashes, split_symver};
use bald_layout_types::{CopyRelocation, DynStringOffset, DynamicSymbolHash, DynsymMap, GlobalSet};
use bald_parallel_write::UninitVec;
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
) -> Result<BuiltSymbols> {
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
    let final_symbol_count = undefined_imports
        .len()
        .checked_add(canonical_imports.len())
        .and_then(|count| count.checked_add(inputs.copies.len()))
        .and_then(|count| count.checked_add(inputs.exports.len()))
        .and_then(|count| count.checked_add(inputs.participating_naked.len()))
        .and_then(|count| count.checked_add(1))
        .context("dynamic-symbol count overflows usize")?;
    u32::try_from(final_symbol_count).context("dynamic-symbol count exceeds u32")?;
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
            inputs.participating_naked,
            order,
        )?;
    } else {
        build_small(&mut symbols, resolution, inputs.participating_naked, order)?;
    }
    insert_participating(
        &mut symbols,
        resolution,
        inputs.participating_naked,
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
    // Name parsing is the expensive part of this path. Prove the compact
    // offset bound from the names we already collected instead of rescanning
    // every global before entering the builder.
    crate::base::validate_dynstr_growth(
        symbols.dynstr.len(),
        names
            .iter()
            .map(|name| name.len())
            .chain(participating.iter().map(|global| {
                split_symver(resolution.globals[global.index()].name)
                    .0
                    .len()
            })),
        "dynamic symbol",
    )?;
    let mut offsets = Vec::with_capacity(names.len());
    let mut next = symbols.dynstr.len();
    for name in &names {
        offsets.push(DynStringOffset::from_usize_unchecked(next));
        next += name.len() + 1;
    }
    // Leave room for DT_NEEDED and version strings so the first small append
    // does not copy the complete multi-MiB table.
    let start = symbols.dynstr.len();
    symbols.dynstr.reserve(next - start + (64 << 10));
    // The names and their terminators cover `start..next` exactly, so the
    // workers write it directly: zero-filling hundreds of MiB first was a
    // serial pass of its own, page faults included.
    let base = symbols.dynstr.as_mut_ptr() as usize;
    // Names sit scattered across the inputs' string tables and this is
    // usually their first read since resolution, so each worker walks a run
    // of names in order and fetches a few ahead.
    const RUN: usize = 4096;
    const AHEAD: usize = 8;
    let mut hashes = UninitVec::<DynamicSymbolHash>::new(names.len());
    let hashes_out = hashes.writer();
    names
        .par_chunks(RUN)
        .zip(offsets.par_chunks(RUN))
        .enumerate()
        .for_each(|(run, (names, offsets))| {
            for (index, (&name, &offset)) in names.iter().zip(offsets).enumerate() {
                if let Some(ahead) = names.get(index + AHEAD) {
                    prefetch_read(ahead.as_ptr());
                }
                // SAFETY: the prefix sum assigned each name a distinct range
                // inside the reserved capacity, and runs partition the
                // hash slots.
                unsafe {
                    let destination = (base as *mut u8).add(offset.index());
                    std::ptr::copy_nonoverlapping(name.as_ptr(), destination, name.len());
                    destination.add(name.len()).write(0);
                    hashes_out.write(
                        run * RUN + index,
                        dynamic_symbol_hashes(name, policy.hash_style).into(),
                    );
                }
            }
        });
    // SAFETY: every slot was written above.
    symbols.hashes = unsafe { hashes.assume_init() };
    // SAFETY: every byte of `start..next` was written above.
    unsafe { symbols.dynstr.set_len(next) };
    let first_index = symbols.dynsyms.len() as u32 + 1;
    for (index, &global) in order.iter().enumerate() {
        symbols.map.insert(
            global,
            DynamicSymbolId::from_u32(first_index + index as u32),
        );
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
        order.iter().chain(participating).map(|global| {
            split_symver(resolution.globals[global.index()].name)
                .0
                .len()
        }),
        "dynamic symbol",
    )?;
    symbols.dynsyms.reserve(order.len());
    symbols.name_offsets.reserve(order.len());
    symbols.map.reserve(order.len());
    for global in order {
        let index = symbols.dynsyms.len() as u32 + 1;
        symbols.map.insert(global, DynamicSymbolId::from_u32(index));
        symbols.dynsyms.push(global);
        symbols
            .name_offsets
            .push(DynStringOffset::from_usize_unchecked(symbols.dynstr.len()));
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

/// A prefetch hint for the cache line at `address`.
#[inline(always)]
fn prefetch_read(address: *const u8) {
    #[cfg(target_arch = "x86_64")]
    // SAFETY: a prefetch hint; it never faults.
    unsafe {
        use core::arch::x86_64::{_MM_HINT_T0, _mm_prefetch};
        _mm_prefetch(address.cast(), _MM_HINT_T0);
    }
    #[cfg(not(target_arch = "x86_64"))]
    let _ = address;
}
