//! Final SHF_MERGE liveness filtering, rebasing, and write planning.

use anyhow::{Result, bail};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use std::sync::atomic::{AtomicU64, Ordering};

use bald_arithmetic::align_up_pow2 as align_up;
use bald_elf_types::{SHF_ALLOC, STB_LOCAL, STT_SECTION};
use bald_input_storage::LinkStorage;
use bald_input_types::{FileRef, InputSectionId, InputSymbolId, ObjectFile, SymbolId};
use bald_layout_bin_merge_core::merge_index::MergeIndex;
use bald_layout_bin_merge_core::{
    LARGE_MERGE_OFFSETS, LARGE_MERGE_SHARDS, SMALL_MERGE_OFFSETS, SMALL_MERGE_SHARDS,
};
use bald_layout_bin_merge_dedup::{
    MergeNameId, PreDedup, PreDedupN, expand_ordered, expand_results, first_result,
};
use bald_layout_merge_types::{
    FragMap, LazyFrags, MergeFrag, MergeMapId, MergeRoot, MergeWrite, MergeWritePlan,
    MergeWritePlanBuilder, OutputSectionId,
};
use bald_layout_placement::{DROPPED, Placement};
use bald_layout_script_types::OutSecs;
use bald_parallel_write::prefetch_ahead;
use bald_resolve_types::{Definition, Resolution};

type MergeStreams<'link> = Vec<(OutputSectionId, Vec<MergeWrite<'link>>)>;

/// Deduplicated-fragment liveness for one content shard, keyed by canonical
/// output name and old shard-local offset. Shards are disjoint, so each is
/// filled and queried by its own worker.
enum ShardLiveness {
    /// One bit per shard-local byte offset. Atomic words let every worker
    /// mark any shard, so marking runs per input section.
    Dense(Vec<Vec<AtomicU64>>),
    Sparse(FxHashSet<(MergeNameId, u32)>),
}

impl ShardLiveness {
    fn new_all<const OFFSETS: usize>(pd: &PreDedupN<'_, OFFSETS>, whole: &[bool]) -> Vec<Self> {
        let bytes: u64 = pd
            .shards
            .iter()
            .flat_map(|shard| shard.sizes.iter().enumerate())
            .filter(|(name, _)| !whole[*name])
            .map(|(_, size)| *size)
            .sum();
        let fragments: usize = pd
            .scanned
            .iter()
            .enumerate()
            .filter(|(si, _)| !whole[pd.sec_ni[*si].index()])
            .map(|(_, (scan, _))| scan.len())
            .sum();
        // A bit per possible byte offset avoids repeated hashing for dense
        // string pools. Keep sparse lookup for unusually long fragments.
        let dense = bytes <= 64 << 20 && bytes <= fragments as u64 * 128;
        pd.shards
            .iter()
            .map(|shard| {
                if dense {
                    Self::Dense(
                        shard
                            .sizes
                            .iter()
                            .enumerate()
                            .map(|(name, size)| {
                                if whole[name] {
                                    Vec::new()
                                } else {
                                    (0..size.div_ceil(64)).map(|_| AtomicU64::new(0)).collect()
                                }
                            })
                            .collect(),
                    )
                } else {
                    Self::Sparse(FxHashSet::default())
                }
            })
            .collect()
    }

    #[inline]
    fn count_owned<'a>(
        &self,
        name: MergeNameId,
        fragments: impl Iterator<Item = &'a MergeFrag>,
    ) -> (usize, usize) {
        let (mut owners, mut kept) = (0, 0);
        for fragment in fragments {
            if fragment.owned {
                owners += 1;
                kept += self.contains(name, fragment.out_off) as usize;
            }
        }
        (owners, kept)
    }

    fn insert(&mut self, name: MergeNameId, offset: u32) {
        match self {
            Self::Dense(_) => self.mark(name, offset),
            Self::Sparse(set) => {
                set.insert((name, offset));
            }
        }
    }

    /// Mark a dense shard from any worker.
    fn mark(&self, name: MergeNameId, offset: u32) {
        if let Self::Dense(names) = self {
            names[name.index()][offset as usize / 64]
                .fetch_or(1 << (offset % 64), Ordering::Relaxed);
        }
    }

    fn contains(&self, name: MergeNameId, offset: u32) -> bool {
        match self {
            Self::Dense(names) => {
                names[name.index()][offset as usize / 64].load(Ordering::Relaxed)
                    & (1 << (offset % 64))
                    != 0
            }
            Self::Sparse(set) => set.contains(&(name, offset)),
        }
    }
}

/// Prefetch hint for merge input `si`'s section header.
#[inline(always)]
fn prefetch_merge_header(files: &[FileRef], merge_inputs: &[InputSectionId], si: usize) {
    if let Some(section) = merge_inputs.get(si)
        && let Some(file) = files.get(section.file().index())
    {
        file.prefetch_section_header(section.section().index());
    }
}

/// Mark the fragment containing `in_off` live; false when none covers it.
fn mark_merge_fragment(frags: &[MergeFrag], live: &FragLive, si: usize, in_off: u64) -> bool {
    let i = frags.partition_point(|f| f.in_off as u64 <= in_off);
    let Some(i) = i.checked_sub(1) else {
        return false;
    };
    let f = frags[i];
    if in_off - f.in_off as u64 >= f.len as u64 {
        return false;
    }
    live.mark(si, i);
    true
}

/// One liveness bit per fragment occurrence of every merge input whose
/// output name can lose fragments, packed into one table: a fraction of the
/// memory, and of the initialization, of a flag vector per input.
struct FragLive {
    base: Vec<usize>,
    words: Vec<AtomicU64>,
}

impl FragLive {
    fn new(counts: impl Iterator<Item = (usize, bool)>) -> Self {
        let mut base = Vec::new();
        let mut whole = Vec::new();
        let mut total = 0usize;
        for (count, all_live) in counts {
            base.push(total);
            if all_live {
                whole.push((total, count));
            }
            total += count;
        }
        let words: Vec<AtomicU64> = (0..total.div_ceil(64)).map(|_| AtomicU64::new(0)).collect();
        let live = Self { base, words };
        for (start, count) in whole {
            for bit in start..start + count {
                live.set(bit);
            }
        }
        live
    }

    #[inline]
    fn set(&self, bit: usize) {
        self.words[bit / 64].fetch_or(1 << (bit % 64), Ordering::Relaxed);
    }

    #[inline]
    fn mark(&self, si: usize, fragment: usize) {
        self.set(self.base[si] + fragment);
    }

    #[inline]
    fn get(&self, si: usize, fragment: usize) -> bool {
        let bit = self.base[si] + fragment;
        self.words[bit / 64].load(Ordering::Relaxed) & (1 << (bit % 64)) != 0
    }
}

/// Remove unreferenced fragments from allocated SHF_MERGE sections after
/// ordinary section GC has settled. Mergeable sections carry no relocations
/// (the classifier deliberately sends those through the ordinary copy path),
/// so their liveness graph has no outgoing edges: surviving relocation sites
/// and symbols are the complete root set.
fn gc_merge_fragments<'link, const SHARDS: usize, const OFFSETS: usize>(
    pd: &mut PreDedupN<'link, OFFSETS>,
    files: &[FileRef<'link>],
    resolution: &Resolution<'link>,
    dropped: &(dyn Fn(usize, usize) -> bool + Sync),
    merge_inputs: &[InputSectionId],
    script: Option<&bald_script_sections::Sections>,
    merge_roots: Option<&[MergeRoot]>,
) -> Result<Option<Vec<bool>>> {
    debug_assert_eq!(OFFSETS, SHARDS + 1);
    let merge_index = MergeIndex::new(
        files.len(),
        (merge_inputs.iter()).map(|s| (s.file().index(), s.section().index())),
    );
    // A canonical output name is wholly live only when every input section
    // contributing to it is retained as a unit. Such a group cannot lose a
    // deduplicated fragment, so it can stay out of the hash/remap passes
    // below. Keep this proof per output name rather than per input section:
    // deduplication may make a fragment in one section share an owner with a
    // different section carrying the same canonical name.
    let mut wholly_live_names = vec![true; pd.names.len()];
    let mut needs_symbol_roots = vec![false; files.len()];

    // Non-allocated merge sections are debug/string-table material, not part
    // of the section-GC graph. Retain them exactly as before. Explicit KEEP
    // and SHF_GNU_RETAIN likewise mean the whole input section, not merely
    // the fragments for which an ordinary relocation happens to survive.
    const SHF_GNU_RETAIN: u64 = 1 << 21;
    let mut whole_inputs = vec![false; merge_inputs.len()];
    for (si, &section) in merge_inputs.iter().enumerate() {
        let obj = files[section.file().index()];
        let shdr = &obj.sections[section.section().index()];
        let keep = script.is_some_and(|script| {
            matches!(
                script.place(
                    obj.origin.source(obj.name),
                    obj.section_name(shdr),
                    shdr.sh_flags
                ),
                Some(bald_script_sections::Place::Into { keep: true, .. })
            )
        });
        let whole = shdr.sh_flags & SHF_ALLOC == 0 || shdr.sh_flags & SHF_GNU_RETAIN != 0 || keep;
        wholly_live_names[pd.sec_ni[si].index()] &= whole;
        whole_inputs[si] = whole;
        needs_symbol_roots[section.file().index()] |= !whole && obj.has_merge_symbol;
    }

    if wholly_live_names.iter().all(|&whole| whole) {
        return Ok(None);
    }
    // Wholly retained names never enter liveness filtering. In particular,
    // debug-string pools need no per-occurrence mark arrays.
    // Marking is idempotent, so roots are applied from many workers.
    let live = FragLive::new(pd.scanned.iter().enumerate().map(|(si, (scan, _))| {
        if wholly_live_names[pd.sec_ni[si].index()] {
            (0, false)
        } else {
            (scan.len(), whole_inputs[si])
        }
    }));

    // A named symbol retained in the static/dynamic symbol tables must still
    // denote bytes. Compiler-private .L names are omitted from the output and
    // become live through their relocation sites instead.
    let symbol_roots: Vec<Vec<(usize, u64)>> = files
        .par_iter()
        .enumerate()
        .map(|(fi, obj)| {
            let mut roots = Vec::new();
            if !needs_symbol_roots[fi] {
                return roots;
            }
            // Every symbol asks: a dense table beats a search per symbol.
            let mut merge_of = vec![None; obj.sections.len()];
            for &(shndx, id) in merge_index.file(fi) {
                merge_of[shndx as usize] = Some(id);
            }
            for (sym_idx, sym) in obj.symbols.iter().enumerate() {
                if sym.sym_type() == STT_SECTION || sym.is_undef() || sym.is_abs() {
                    continue;
                }
                let Some(shndx) = obj.sym_real_section(sym_idx) else {
                    continue;
                };
                let Some(si) = merge_of.get(shndx.index()).copied().flatten() else {
                    continue;
                };
                // Decode the name only for symbols in a merge input.
                let name = obj.sym_name(sym);
                if sym.binding() == STB_LOCAL && (name.is_empty() || name.starts_with(b".L")) {
                    continue;
                }
                let si = si.index();
                if !wholly_live_names[pd.sec_ni[si].index()] {
                    roots.push((si, sym.st_value));
                }
            }
            roots
        })
        .collect();
    symbol_roots.par_iter().for_each(|roots| {
        for &(si, offset) in roots {
            mark_merge_fragment(pd.fragments(si), &live, si, offset);
        }
    });
    // Relocations in discarded allocated sections do not keep their target;
    // every other allocated site does. Section GC normally already streamed
    // these relocations (`.eh_frame`'s included) into a compact root list;
    // the raw scan is the fallback for callers without one.
    let mark_root = |source_obj: &ObjectFile, target: InputSectionId, in_off: i128| {
        if !(0..=u64::MAX as i128).contains(&in_off) {
            return Ok(());
        }
        let Some(si) = merge_index.get(target.file().index(), target.section().index()) else {
            return Ok(());
        };
        let si = si.index();
        if wholly_live_names[pd.sec_ni[si].index()] {
            return Ok(());
        }
        let frags = pd.fragments(si);
        if !mark_merge_fragment(frags, &live, si, in_off as u64) {
            let target_obj = files[target.file().index()];
            bail!(
                "{}: live relocation references offset {:#x} outside merge section {}",
                source_obj.name,
                in_off,
                String::from_utf8_lossy(
                    target_obj.section_name(&target_obj.sections[target.section().index()])
                )
            );
        }
        Ok(())
    };
    if let Some(roots) = merge_roots
        && let Some(error) = roots
            .par_iter()
            .map(|root| {
                let source_obj = files[root.file.index()];
                let source = root.source_section.index();
                // Section GC records merge roots from allocated sources only.
                debug_assert!(
                    source >= source_obj.sections.len()
                        || source_obj.sections[source].sh_flags & SHF_ALLOC != 0
                );
                if source >= source_obj.sections.len() || dropped(root.file.index(), source) {
                    return Ok(());
                }
                mark_root(
                    source_obj,
                    InputSectionId::new(root.file, root.target_section),
                    root.offset as i128,
                )
            })
            .find_first(Result::is_err)
    {
        return error.map(|()| None);
    }
    let scan_source = |fi: usize, obj: &ObjectFile, source: usize| -> Result<()> {
        for rela in obj.relas_for(source)? {
            let input_sym = SymbolId::from_u32(rela.sym()).index();
            let target = if input_sym < obj.first_global {
                Some(InputSymbolId::from_usize_unchecked(fi, input_sym))
            } else {
                let Some(&gidx) = resolution.file_globals[fi].get(input_sym - obj.first_global)
                else {
                    continue;
                };
                match resolution.globals[gidx.index()].def {
                    Definition::Section(origin) => Some(origin),
                    _ => None,
                }
            };
            let Some(target) = target else {
                continue;
            };
            let target_obj = files[target.file.index()];
            let Some(sym) = target_obj.symbols.get(target.sym.index()) else {
                continue;
            };
            let Some(target_section) = target_obj.sym_real_section(target.sym.index()) else {
                continue;
            };
            if merge_index
                .get(target.file.index(), target_section.index())
                .is_none()
            {
                continue;
            }
            // Only a section-symbol relocation uses its addend to select the
            // merge fragment. A named symbol's value was already mapped as a
            // unit; PC-relative encoding biases such as -4 must not move
            // liveness to the preceding string.
            let in_off = if sym.sym_type() == STT_SECTION {
                sym.st_value as i128 + rela.r_addend as i128
            } else {
                sym.st_value as i128
            };
            mark_root(
                obj,
                InputSectionId::new(target.file, target_section),
                in_off,
            )?;
        }
        Ok(())
    };
    if merge_roots.is_none()
        && let Some(error) = files
            .par_iter()
            .enumerate()
            .map(|(fi, obj)| {
                for source in 0..obj.sections.len() {
                    if dropped(fi, source) || obj.sections[source].sh_flags & SHF_ALLOC == 0 {
                        continue;
                    }
                    scan_source(fi, obj, source)?;
                }
                Ok(())
            })
            .find_first(Result::is_err)
    {
        return error.map(|()| None);
    }

    // Convert occurrence liveness to deduplicated-fragment liveness. The key
    // is (canonical output name, content shard, old shard-local offset): one
    // live duplicate therefore keeps its single shared output copy. Every
    // pass below touches one content shard's fragments per worker.
    let mut live_unique = ShardLiveness::new_all(pd, &wholly_live_names);
    let pd_view = &*pd;
    let dense = live_unique
        .iter()
        .all(|shard| matches!(shard, ShardLiveness::Dense(_)));
    let (owners, kept) = if dense {
        // Per input section instead of per shard: every worker participates,
        // and no shard walks the whole section list for its own slices.
        let live_unique = &live_unique;
        pd_view
            .scanned
            .par_iter()
            .enumerate()
            .for_each(|(si, &(scan, offsets))| {
                let name = pd_view.sec_ni[si];
                if wholly_live_names[name.index()] {
                    return;
                }
                let frags = pd_view.fragments(si);
                for (sh, shard_live) in live_unique.iter().enumerate() {
                    for e in &scan[offsets[sh] as usize..offsets[sh + 1] as usize] {
                        if live.get(si, e.fi.index()) {
                            shard_live.mark(name, frags[e.fi.index()].out_off);
                        }
                    }
                }
            });
        pd_view
            .scanned
            .par_iter()
            .enumerate()
            .map(|(si, &(scan, offsets))| {
                let name = pd_view.sec_ni[si];
                if pd_view.representatives[si].index() != si || wholly_live_names[name.index()] {
                    return (0, 0);
                }
                let frags = pd_view.fragments(si);
                let (mut owners, mut kept) = (0usize, 0usize);
                for (sh, shard_live) in live_unique.iter().enumerate() {
                    let (owned, live) = shard_live.count_owned(
                        name,
                        scan[offsets[sh] as usize..offsets[sh + 1] as usize]
                            .iter()
                            .map(|entry| &frags[entry.fi.index()]),
                    );
                    owners += owned;
                    kept += live;
                }
                (owners, kept)
            })
            .reduce(|| (0, 0), |a, b| (a.0 + b.0, a.1 + b.1))
    } else {
        live_unique
            .par_iter_mut()
            .enumerate()
            .map(|(sh, shard_live)| {
                for (si, &(scan, offsets)) in pd_view.scanned.iter().enumerate() {
                    let name = pd_view.sec_ni[si];
                    if wholly_live_names[name.index()] {
                        continue;
                    }
                    let frags = pd_view.fragments(si);
                    for e in &scan[offsets[sh] as usize..offsets[sh + 1] as usize] {
                        if live.get(si, e.fi.index()) {
                            shard_live.insert(name, frags[e.fi.index()].out_off);
                        }
                    }
                }
                let (mut owners, mut kept) = (0usize, 0usize);
                for (si, &(scan, offsets)) in pd_view.scanned.iter().enumerate() {
                    let name = pd_view.sec_ni[si];
                    if pd_view.representatives[si].index() != si || wholly_live_names[name.index()]
                    {
                        continue;
                    }
                    let frags = pd_view.fragments(si);
                    let (owned, live) = shard_live.count_owned(
                        name,
                        scan[offsets[sh] as usize..offsets[sh + 1] as usize]
                            .iter()
                            .map(|entry| &frags[entry.fi.index()]),
                    );
                    owners += owned;
                    kept += live;
                }
                (owners, kept)
            })
            .reduce(|| (0, 0), |a, b| (a.0 + b.0, a.1 + b.1))
    };
    if kept == owners {
        return Ok(None);
    }

    // Reassign compact shard-local offsets in the original owner order, then
    // rewrite every duplicate's map through the same table.
    // Fragment GC replaces every shard's size table. Move the old tables
    // into the compaction workspace instead of copying them; they are put
    // back after the fragment offsets have been rewritten.
    let mut new_sizes: Vec<Vec<u64>> = pd
        .shards
        .iter_mut()
        .map(|shard| std::mem::take(&mut shard.sizes))
        .collect();
    let pd_view = &*pd;
    // Every shard visits every compacted section: read each one's cold
    // header once here rather than once per shard.
    let ahead_on = prefetch_ahead();
    let aligns: Vec<u64> = (merge_inputs.par_iter().enumerate())
        .map(|(si, section)| {
            if ahead_on {
                prefetch_merge_header(files, merge_inputs, si + 16);
            }
            let name = pd_view.sec_ni[si];
            if pd_view.representatives[si].index() != si || wholly_live_names[name.index()] {
                return 1;
            }
            files[section.file().index()].sections[section.section().index()]
                .sh_addralign
                .max(1)
        })
        .collect();
    // Dedup let a stricter section share an owner only where the owner's
    // first offset suited it. Re-placing the owner must keep that, so it takes
    // the strictest alignment among its users. Owners are re-placed in their
    // original offset order, so each name's sorted users need one cursor.
    let mut shared = vec![vec![Vec::<(u32, u64)>::new(); wholly_live_names.len()]; SHARDS];
    for si in (0..aligns.len()).filter(|&si| aligns[si] > 1) {
        let name = pd_view.sec_ni[si].index();
        for f in pd_view.fragments(si).iter().filter(|f| !f.owned) {
            shared[usize::from(f.shard)][name].push((f.out_off, aligns[si]));
        }
    }
    let remaps: Vec<FxHashMap<(MergeNameId, u32), u32>> = new_sizes
        .par_iter_mut()
        .zip(&live_unique)
        .zip(&mut shared)
        .enumerate()
        .map(|(sh, ((sizes, shard_live), shared))| {
            for (ni, size) in sizes.iter_mut().enumerate() {
                if !wholly_live_names[ni] {
                    *size = 0;
                }
            }
            for users in shared.iter_mut() {
                users.sort_unstable();
            }
            let mut cursor = vec![0usize; sizes.len()];
            let mut remap = FxHashMap::default();
            for (si, &(scan, offsets)) in pd_view.scanned.iter().enumerate() {
                let name = pd_view.sec_ni[si];
                if pd_view.representatives[si].index() != si || wholly_live_names[name.index()] {
                    continue;
                }
                let frags = pd_view.fragments(si);
                let (users, next) = (&shared[name.index()], &mut cursor[name.index()]);
                for e in &scan[offsets[sh] as usize..offsets[sh + 1] as usize] {
                    let f = frags[e.fi.index()];
                    if !f.owned {
                        continue;
                    }
                    let mut align = aligns[si];
                    while let Some(&(off, user)) = users.get(*next)
                        && off <= f.out_off
                    {
                        if off == f.out_off {
                            align = align.max(user);
                        }
                        *next += 1;
                    }
                    if !shard_live.contains(name, f.out_off) {
                        continue;
                    }
                    let local = &mut sizes[name.index()];
                    let new = align_up(*local, align);
                    *local = new + f.len as u64;
                    remap.insert((name, f.out_off), new as u32);
                }
            }
            remap
        })
        .collect();
    drop(live_unique);
    let (scanned, sec_ni, representatives) = (&pd.scanned, &pd.sec_ni, &pd.representatives);
    pd.frag_tables
        .par_iter_mut()
        .zip(&pd.frag_table_sections)
        .for_each(|(frags, &owner)| {
            let si = owner.index();
            let name = sec_ni[si];
            if representatives[si].index() != si || wholly_live_names[name.index()] {
                return;
            }
            let (scan, offsets) = scanned[si];
            for (sh, remap) in remaps.iter().enumerate() {
                for e in &scan[offsets[sh] as usize..offsets[sh + 1] as usize] {
                    let f = &mut frags[e.fi.index()];
                    match remap.get(&(name, f.out_off)) {
                        Some(&new) => f.out_off = new,
                        None => {
                            f.out_off = 0;
                            f.owned = false;
                        }
                    }
                }
            }
        });
    for (sh, sizes) in new_sizes.into_iter().enumerate() {
        pd.shards[sh].sizes = sizes;
        // Coalesced runs for a compacted name cannot be filtered safely, but
        // wholly-live names were not touched above and their original streams
        // remain exact. Keep those large debug-string streams and clear only
        // the names the finalizer must rebuild from the compact fragment maps.
        if let Some(writes) = pd.shards[sh].writes.as_mut() {
            for (ni, writes) in writes.iter_mut().enumerate() {
                if !wholly_live_names[ni] {
                    writes.clear();
                }
            }
        }
    }
    for whole in &mut wholly_live_names {
        *whole = !*whole;
    }
    Ok(Some(wholly_live_names))
}

#[derive(Clone, Copy)]
pub struct MergeDedupContext<'a, 'opts, 'link> {
    pub storage: &'link LinkStorage,
    pub files: &'a [FileRef<'link>],
    pub resolution: &'a Resolution<'link>,
    pub gc_sections: bool,
    pub script: Option<&'opts bald_script_sections::Sections>,
    pub merge_inputs: &'a [InputSectionId],
    pub merge_roots: Option<&'a [MergeRoot]>,
}

/// Fragment liveness for a prescanned dedup, computed before binning places
/// any section: `dropped(file, section)` must say exactly which sections the
/// placements will mark `DROPPED`. `finish_merge_dedup` then takes the result.
pub fn gc_prescanned<'link>(
    dedup: &mut PreDedup<'link>,
    context: MergeDedupContext<'_, '_, 'link>,
    dropped: &(dyn Fn(usize, usize) -> bool + Sync),
) -> Result<Option<Vec<bool>>> {
    let MergeDedupContext {
        files,
        resolution,
        script,
        merge_inputs,
        merge_roots,
        ..
    } = context;
    match dedup {
        PreDedup::Small(pd) => gc_merge_fragments::<SMALL_MERGE_SHARDS, SMALL_MERGE_OFFSETS>(
            pd,
            files,
            resolution,
            dropped,
            merge_inputs,
            script,
            merge_roots,
        ),
        PreDedup::Large(pd) => gc_merge_fragments::<LARGE_MERGE_SHARDS, LARGE_MERGE_OFFSETS>(
            pd,
            files,
            resolution,
            dropped,
            merge_inputs,
            script,
            merge_roots,
        ),
    }
}

/// `gc_done` carries `gc_prescanned`'s result when it already ran.
#[derive(Clone, Copy)]
enum FinishedTable<'link> {
    Eager(&'link [MergeFrag]),
    Lazy(&'link LazyFrags<'link>),
}

pub fn finish_merge_dedup<'link, const SHARDS: usize, const OFFSETS: usize>(
    mut pd: PreDedupN<'link, OFFSETS>,
    context: MergeDedupContext<'_, '_, 'link>,
    gc_done: Option<Option<Vec<bool>>>,
    outsecs: &mut OutSecs,
    placements: &mut [&'link mut [Placement]],
    merge: &mut Vec<FragMap<'link>>,
) -> Result<(bool, MergeWritePlan<'link>)> {
    let MergeDedupContext {
        storage,
        files,
        resolution,
        gc_sections,
        script,
        merge_inputs,
        merge_roots,
    } = context;
    debug_assert_eq!(OFFSETS, SHARDS + 1);
    // MergeFrag and MergeWrite deliberately keep offsets at u32 for the hot
    // relocation and copy paths. GC reads those offsets before it compacts
    // them, so prove the content-only shard sizes at this existing barrier;
    // no branch is added to either per-fragment dedup loop.
    if gc_sections {
        for shard in &pd.shards {
            for (ni, &size) in shard.sizes.iter().enumerate() {
                if size > u32::MAX as u64 {
                    return Err(bald_error::unsupported(format!(
                        "merged section {} is larger than 4 GiB",
                        String::from_utf8_lossy(pd.names[ni])
                    )));
                }
            }
        }
    }
    let filtered_names = match gc_done {
        Some(names) => names,
        None if gc_sections => gc_merge_fragments::<SHARDS, OFFSETS>(
            &mut pd,
            files,
            resolution,
            &|file, section| {
                placements[file]
                    .get(section)
                    .is_none_or(|p| p.out_sec == DROPPED)
            },
            merge_inputs,
            script,
            merge_roots,
        )?,
        None => None,
    };
    let PreDedupN {
        scanned,
        orders,
        names,
        name_meta,
        name_align,
        sec_ni,
        representatives,
        mut frag_tables,
        frag_table_of,
        frag_table_sections,
        results,
        result_start,
        deferred,
        shards,
        many_merge_frags,
        compact_merge_radix,
    } = pd;

    // Intern the canonical output names in first-occurrence (command-line)
    // order.
    let mut osec_of: Vec<OutputSectionId> = Vec::with_capacity(names.len());
    for (ni, &nm) in names.iter().enumerate() {
        let (fl, ty) = name_meta[ni];
        let idx = outsecs.get_sec(nm, fl, ty);
        outsecs.secs[idx.index()].align = outsecs.secs[idx.index()].align.max(name_align[ni]);
        osec_of.push(idx);
    }
    let sec_out: Vec<OutputSectionId> = sec_ni.iter().map(|&name| osec_of[name.index()]).collect();
    let noutsec = outsecs.secs.len();

    // Lay the shard regions end to end within each output section. The
    // fixed-size per-section array avoids a per-section allocation.
    let mut name_of_output: Vec<Option<MergeNameId>> = vec![None; noutsec];
    for (ni, &os) in osec_of.iter().enumerate() {
        name_of_output[os.index()] = Some(MergeNameId::from_usize_unchecked(ni));
    }
    let mut shard_base = vec![[0u64; SHARDS]; noutsec];
    for osec_i in 0..noutsec {
        let Some(name) = name_of_output[osec_i] else {
            continue;
        };
        for (sh, shard) in shards.iter().enumerate() {
            if shard.sizes[name.index()] > 0 {
                let osec = &mut outsecs.secs[osec_i];
                let base = align_up(osec.size, osec.align);
                shard_base[osec_i][sh] = base;
                osec.size = base + shard.sizes[name.index()];
            }
        }
        if outsecs.secs[osec_i].size > u32::MAX as u64 {
            return Err(bald_error::unsupported(format!(
                "merged output section {} is larger than 4 GiB",
                String::from_utf8_lossy(&outsecs.secs[osec_i].name)
            )));
        }
    }

    // The dedup workers appended owners exactly as they assigned offsets.
    // Preserve those per-(shard, output-section) streams for the writer: it
    // can then copy consecutive output ranges instead of walking every input
    // fragment again and faulting output pages in hash-scattered order.
    let mut merge_writes = MergeWritePlanBuilder::new(noutsec);
    for (sh, shard) in shards.into_iter().enumerate() {
        let Some(by_name) = shard.writes else {
            continue;
        };
        for (ni, writes) in by_name.into_iter().enumerate() {
            if writes.is_empty() {
                continue;
            }
            let outsec = osec_of[ni];
            let base = shard_base[outsec.index()][sh] as u32;
            merge_writes.push_rebased(outsec, writes, base, outsecs.secs[outsec.index()].size)?;
        }
    }

    // Rebase each ordinary table's shard-local offsets in place. A giant
    // link's deferred (debug-string) tables are instead expanded from their
    // scan-order results on first use: relocation apply, in the parallel
    // write, rather than this barrier. Deferred names are unallocated, so
    // fragment GC never compacts them.
    frag_tables
        .par_iter_mut()
        .zip(&frag_table_sections)
        .enumerate()
        .for_each(|(table, (frags, &si))| {
            if deferred[table] {
                return;
            }
            let bases = shard_base[sec_out[si.index()].index()].map(|base| base as u32);
            for f in frags.iter_mut() {
                f.out_off += bases[usize::from(f.shard)];
            }
        });
    let results: Option<&'link [u32]> =
        (deferred.iter().any(|&d| d)).then(|| &storage.retain(results)[..]);
    let tables: Vec<FinishedTable<'link>> = frag_tables
        .into_iter()
        .zip(&frag_table_sections)
        .enumerate()
        .map(|(table, (frags, &si))| {
            let Some(results) = results.filter(|_| deferred[table]) else {
                return FinishedTable::Eager(frags);
            };
            let bases = shard_base[sec_out[si.index()].index()].map(|base| base as u32);
            let scan = scanned[si.index()];
            let order = orders[si.index()];
            let results = &results[result_start[table]..result_start[table + 1]];
            let first = first_result::<SHARDS, OFFSETS>(scan, results, bases);
            let finish = move || match order {
                Some(order) => {
                    let (frags, radix) = expand_ordered::<SHARDS, OFFSETS>(
                        storage,
                        scan,
                        order,
                        results,
                        bases,
                        compact_merge_radix,
                    );
                    (frags, Some(radix))
                }
                None => (
                    &*expand_results::<SHARDS, OFFSETS>(storage, scan, results, bases),
                    None,
                ),
            };
            // SAFETY: the validated nonempty scan expands to scan.0.len()
            // fragments; expand_ordered builds its radix from those same
            // offsets and indices. Metadata teardown does not read input.
            FinishedTable::Lazy(unsafe {
                storage.retain_borrowed(LazyFrags::new(scan.0.len(), first, finish))
            })
        })
        .collect();

    // GC compaction invalidates the deduplicator's possibly-coalesced stream
    // only for the names it remapped. Rebuild those from their compact owner
    // maps; wholly-live streams already entered `merge_writes` above, and the
    // small-link writer walks fragment maps directly.
    if let Some(filtered_names) = filtered_names.filter(|_| many_merge_frags) {
        // Shards own disjoint output ranges. Rebuild their streams in parallel,
        // then append them in the original shard/name order for validation and
        // deterministic output planning. Every shard visits every rebuilt
        // section, so resolve each one's bytes once here instead of having
        // all shards miss on the same cold section headers.
        let ahead_on = prefetch_ahead();
        let rebuilt_data: Vec<&'link [u8]> = merge_inputs
            .par_iter()
            .enumerate()
            .map(|(si, &section)| {
                if ahead_on {
                    prefetch_merge_header(files, merge_inputs, si + 16);
                }
                if representatives[si].index() != si || !filtered_names[sec_ni[si].index()] {
                    return Ok(&[][..]);
                }
                files[section.file().index()].section_bytes(section.section().index())
            })
            .collect::<Result<_>>()?;
        let rebuilt: Vec<Result<MergeStreams<'link>>> = (0..SHARDS)
            .into_par_iter()
            .map(|sh| {
                let mut streams = Vec::new();
                for (ni, &outsec) in osec_of.iter().enumerate() {
                    if !filtered_names[ni] {
                        continue;
                    }
                    let mut writes: Vec<MergeWrite<'link>> = Vec::new();
                    for si in 0..merge_inputs.len() {
                        if representatives[si].index() != si || sec_ni[si].index() != ni {
                            continue;
                        }
                        let FinishedTable::Eager(frags) = tables[frag_table_of[si].index()] else {
                            unreachable!("compacted names finish their tables eagerly");
                        };
                        let (scan, offsets) = scanned[si];
                        let data = rebuilt_data[si];
                        let first_write = writes.len();
                        for e in &scan[offsets[sh] as usize..offsets[sh + 1] as usize] {
                            let f = frags[e.fi.index()];
                            if !f.owned {
                                continue;
                            }
                            let start = f.in_off as usize;
                            let write =
                                MergeWrite::new(&data[start..start + f.len as usize], f.out_off);
                            // SAFETY: every record since `first_write` points into
                            // this input section's `data` slice.
                            unsafe { write.push_coalesced(&mut writes, first_write) };
                        }
                    }
                    streams.push((outsec, writes));
                }
                Ok(streams)
            })
            .collect();
        for streams in rebuilt {
            for (outsec, writes) in streams? {
                merge_writes.push(outsec, writes, outsecs.secs[outsec.index()].size)?;
            }
        }
    }
    for (si, &rep) in representatives.iter().enumerate() {
        let section = merge_inputs[si];
        placements[section.file().index()][section.section().index()]
            .set_merge_map(MergeMapId::from_usize_unchecked(merge.len()));
        debug_assert_eq!(sec_out[si], sec_out[rep.index()]);
        let owner = rep.index() == si;
        merge.push(match tables[frag_table_of[si].index()] {
            FinishedTable::Eager(frags) if owner => {
                FragMap::new(storage, sec_out[si], frags, compact_merge_radix)
            }
            FinishedTable::Eager(frags) => {
                FragMap::alias(storage, sec_out[si], frags, compact_merge_radix)
            }
            FinishedTable::Lazy(frags) => {
                FragMap::lazy(storage, sec_out[si], frags, compact_merge_radix, owner)
            }
        });
    }
    Ok((many_merge_frags, merge_writes.finish()))
}
