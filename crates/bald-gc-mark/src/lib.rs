//! Staged ELF section-liveness marking and sweeping.

use rayon::prelude::*;
use std::sync::atomic::{AtomicU64, Ordering};

use bald_elf_types::{SHF_ALLOC, SHF_LINK_ORDER, STT_OBJECT};
use bald_gc_edges::{GcEdge, GcEdgeTarget, GcFileEdges};
use bald_gc_pre::{GcPre, dense_idx, script_keep_roots};
use bald_input_storage::LinkStorage;
use bald_input_types::{FileId, FileRef, GlobalId, InputSectionId, SectionId, SymbolId};
use bald_layout_merge_types::MergeRoot;
use bald_parallel_write::prefetch_read;
use bald_resolve_types::{Definition, Resolution};

/// Flat per-section liveness bitmap with atomic test-and-set marking, so
/// the fixpoint can fan a wide frontier across the worker pool. The final
/// live SET is traversal-order independent (marking is monotone), so any
/// interleaving yields the same answer as the serial chase.
///
/// BIT-packed, not byte-packed: the mark is the drain's hottest operation
/// and its access pattern is random, so the working set's size decides
/// how often it stalls — half a million sections is 500KB of AtomicBool
/// bytes (cache-hostile) but ~60KB of bits (L2-resident).
struct Live {
    base: Vec<u32>,
    bits: Vec<AtomicU64>,
}

impl Live {
    fn new(files: &[FileRef]) -> Self {
        let mut base = Vec::with_capacity(files.len() + 1);
        let mut acc = 0u32;
        for f in files {
            base.push(acc);
            acc += f.sections.len() as u32;
        }
        base.push(acc);
        let mut bits = Vec::with_capacity(acc as usize / 64 + 1);
        bits.resize_with(acc as usize / 64 + 1, || AtomicU64::new(0));
        Live { base, bits }
    }
    #[inline]
    fn word_and_bit(&self, section: InputSectionId) -> (&AtomicU64, u64) {
        let f = section.file().index();
        let s = section.section().get();
        debug_assert!(f + 1 < self.base.len());
        debug_assert!(s < self.base[f + 1] - self.base[f]);
        // GC nodes come only from parsed section indices or resolved
        // definitions, both of which are validated against their file. `new`
        // established the parallel base/bitmap capacity once.
        unsafe {
            let index = (*self.base.get_unchecked(f) + s) as usize;
            (self.bits.get_unchecked(index >> 6), 1u64 << (index & 63))
        }
    }

    #[inline]
    fn get(&self, section: InputSectionId) -> bool {
        let (word, bit) = self.word_and_bit(section);
        word.load(Ordering::Relaxed) & bit != 0
    }
    /// True if this call transitioned the section to live.
    ///
    /// Loads before the read-modify-write. Bits are only ever set, never
    /// cleared, so a load that sees the bit is conclusive — and in a
    /// reachability closure most edges point at a section that is already
    /// live, where the plain load leaves the cache line shared instead of
    /// taking it exclusive on every edge.
    #[inline]
    fn mark(&self, section: InputSectionId) -> bool {
        let (word, bit) = self.word_and_bit(section);
        if word.load(Ordering::Relaxed) & bit != 0 {
            return false;
        }
        word.fetch_or(bit, Ordering::Relaxed) & bit == 0
    }
}

/// Apply the precompute's sweep-eligibility bitmap: the work after the mark
/// is only liveness probes and bit sets, with no section flags or names.
fn sweep_pre(pre: &GcPre, live: &Live, files: &[FileRef], discarded: &mut [Option<Vec<bool>>]) {
    discarded
        .par_iter_mut()
        .zip(pre.collectable.par_iter())
        .enumerate()
        .for_each(|(fi, (disc, candidates))| {
            for (w, &word) in candidates.iter().enumerate() {
                let mut bits = word;
                while bits != 0 {
                    let section_id =
                        SectionId::from_usize_unchecked(w * 64 + bits.trailing_zeros() as usize);
                    bits &= bits - 1;
                    let section = InputSectionId::new(FileId::from_usize_unchecked(fi), section_id);
                    if live.get(section) {
                        continue;
                    }
                    disc.get_or_insert_with(|| vec![false; files[fi].sections.len()])
                        [section_id.index()] = true;
                }
            }
        });
}

/// Reuse the compact relocation graph as fragment-GC roots. Local merge
/// references carry their target offset directly in the edge word. A global
/// definition necessarily has a retained name and is already rooted by the
/// merge symbol walk; ELF section symbols (the only references whose addend
/// selects a fragment) are local, so no global resolution is needed here.
/// Binning later filters the source section against final placements, after
/// ICF has added its own discard decisions.
fn merge_roots_from_pre(pre: &GcPre, discarded: &[Option<Vec<bool>>]) -> Vec<MergeRoot> {
    // Per file in parallel (a large link has millions), flattened in file
    // order.
    let per_file: Vec<Vec<MergeRoot>> = pre
        .merge_refs
        .par_iter()
        .enumerate()
        .map(|(fi, refs)| {
            let mask = discarded[fi].as_deref();
            refs.iter()
                .filter(|merge_ref| !mask.is_some_and(|mask| mask[merge_ref.source.index()]))
                .map(|merge_ref| MergeRoot {
                    file: FileId::from_usize_unchecked(fi),
                    source_section: merge_ref.source,
                    target_section: merge_ref.target_section,
                    offset: merge_ref.offset,
                })
                .collect()
        })
        .collect();
    bald_parallel_write::par_flatten(per_file)
}

/// One .eh_frame FDE's conditional edge: a live function keeps its LSDA
/// (and what the LSDA references) alive, but never the reverse.
struct Fde {
    func: InputSectionId,
    lsda_start: u32,
    lsda_len: u32,
}

struct ArmedFdeGroup {
    fdes: Vec<Fde>,
    lsdas: Vec<InputSectionId>,
}

#[derive(Default)]
struct ArmedFdes {
    groups: Vec<ArmedFdeGroup>,
}

fn arm_fdes<F>(pre: &GcPre, files: &[FileRef], target_of: &F) -> ArmedFdes
where
    F: Fn(FileId, SymbolId) -> Option<InputSectionId> + Sync,
{
    let arm_group = |file: FileId, fdes: &[(SymbolId, &[SymbolId])]| {
        let mut out = ArmedFdeGroup {
            fdes: Vec::with_capacity(fdes.len()),
            lsdas: Vec::new(),
        };
        let symbols = files
            .get(file.index())
            .map_or(&[][..], |object| object.symbols);
        for (index, &(func_sym, lsda_syms)) in fdes.iter().enumerate() {
            // The function symbol eight FDEs ahead: its section index is
            // the first, scattered, load `target_of` takes.
            if let Some(&(ahead, _)) = fdes.get(index + 8)
                && let Some(symbol) = symbols.get(ahead.index())
            {
                prefetch_read(symbol);
            }
            let Some(func) = target_of(file, func_sym) else {
                continue;
            };
            let start = out.lsdas.len();
            out.lsdas
                .extend(lsda_syms.iter().filter_map(|&sym| target_of(file, sym)));
            out.fdes.push(Fde {
                func,
                lsda_start: start as u32,
                lsda_len: (out.lsdas.len() - start) as u32,
            });
        }
        out
    };
    let groups: Vec<ArmedFdeGroup> = pre
        .fde_groups
        .par_iter()
        .map(|&group| {
            arm_group(
                group.file(),
                &pre.fdes[group.file().index()][group.start()..group.end()],
            )
        })
        .collect();
    ArmedFdes { groups }
}

/// Default/protected definitions exported by a shared library are roots.
/// The loader may resolve an external reference to any of them even when no
/// input relocation points at the section. Hidden/internal definitions remain
/// ordinary reachability nodes, including names localized by a version script.
pub fn exported_section_roots(
    files: &[FileRef],
    resolution: &Resolution,
    version_script: Option<&bald_version_script::VersionScript>,
) -> Vec<InputSectionId> {
    resolution
        .globals
        .par_iter()
        .enumerate()
        .filter_map(|(index, g)| {
            let Definition::Section(r) = g.def else {
                return None;
            };
            let obj = &files[r.file.index()];
            let sym = obj.symbols.get(r.sym.index())?;
            if !matches!(sym.st_other & 0x3, 0 | 3)
                || version_script.is_some_and(|script| {
                    script
                        .classify_global(&resolution.globals, index, g.name, true)
                        .is_none()
                })
            {
                return None;
            }
            let si = obj.sym_real_section(r.sym.index())?;
            (obj.sections.get(si.index())?.sh_flags & SHF_ALLOC != 0)
                .then_some(InputSectionId::new(r.file, si))
        })
        .collect()
}

/// An executable exports the default/protected definitions whose names an
/// input shared library references or defines, as GNU ld, lld and mold do:
/// the loader binds the library's references to them even when no input
/// relocation reaches their sections.
fn dynamic_reference_roots(
    files: &[FileRef],
    resolution: &Resolution,
    globals: &[Option<GlobalId>],
) -> Vec<InputSectionId> {
    globals
        .par_iter()
        .filter_map(|&global| export_root(files, &resolution.globals[global?.index()], None))
        .collect()
}

/// An executable also exports what `--dynamic-list` and
/// `--export-dynamic-symbol` name (data, for `--dynamic-list-data`), so
/// GNU ld and lld keep those definitions too. Scanned only when one is given.
fn dynamic_list_roots(
    files: &[FileRef],
    resolution: &Resolution,
    list: &bald_version_script::DynamicList,
) -> Vec<InputSectionId> {
    resolution
        .globals
        .par_iter()
        .filter_map(|g| export_root(files, g, Some(list)))
        .collect()
}

/// The allocated section of a default/protected definition, if `list` (when
/// given) names it.
fn export_root(
    files: &[FileRef],
    g: &bald_resolve_types::Global,
    list: Option<&bald_version_script::DynamicList>,
) -> Option<InputSectionId> {
    let Definition::Section(r) = g.def else {
        return None;
    };
    if !matches!(g.visibility(), 0 | 3) {
        return None;
    }
    let obj = &files[r.file.index()];
    if let Some(list) = list {
        let is_data = obj.symbols.get(r.sym.index())?.sym_type() == STT_OBJECT;
        if !list.matches(g.name, is_data) {
            return None;
        }
    }
    let si = obj.sym_real_section(r.sym.index())?;
    (obj.sections.get(si.index())?.sh_flags & SHF_ALLOC != 0)
        .then_some(InputSectionId::new(r.file, si))
}

/// Mark state carried across the staged (resolve-overlapped) gc:
/// `gc_early` builds it at the phase2/merge boundary, `gc_drain` runs the
/// fixpoint concurrently with `resolve_finish`, and `gc_finish` applies
/// the rare final-resolution roots and sweeps.
pub struct GcEarly<'link> {
    pre: GcPre<'link>,
    live: Live,
    worklist: Vec<InputSectionId>,
    targets: Vec<&'link [GcTarget]>,
    fdes: ArmedFdes,
}

/// A resolved global edge target. Zero means unresolved; non-zero words pack
/// an [`InputSectionId`] plus one so the hot table stays one `u64` per entry.
#[repr(transparent)]
#[derive(Clone, Copy, bytemuck::Zeroable)]
struct GcTarget(u64);

impl GcTarget {
    #[inline]
    fn resolved(section: InputSectionId) -> Self {
        Self(((u64::from(section.file().get()) << 32) | u64::from(section.section().get())) + 1)
    }

    #[inline]
    fn section(self) -> Option<InputSectionId> {
        let packed = self.0.checked_sub(1)?;
        Some(InputSectionId::from_u32(
            (packed >> 32) as u32,
            packed as u32,
        ))
    }
}

const _: [(); 8] = [(); std::mem::size_of::<GcTarget>()];

/// Phase-entry proof coupling the validated per-file graph with the target
/// table and the live input collection. Once constructed, the drain can use
/// unchecked indexing in one place rather than re-proving four parallel-slice
/// relationships at every call site.
#[derive(Clone, Copy)]
struct GcGraphView<'a, 'link> {
    files: &'a [GcFileEdges<'link>],
    targets: &'a [&'link [GcTarget]],
}

impl<'a, 'link> GcGraphView<'a, 'link> {
    fn new(pre: &'a GcPre<'link>, targets: &'a [&'link [GcTarget]], files: &[FileRef]) -> Self {
        assert_eq!(pre.per_file.len(), files.len());
        assert_eq!(targets.len(), files.len());
        for (graph, file) in pre.per_file.iter().zip(files) {
            assert_eq!(graph.section_count(), file.sections.len());
        }
        Self {
            files: &pre.per_file,
            targets,
        }
    }

    #[inline]
    fn section(self, section: InputSectionId) -> (&'link [GcEdge], &'link [GcTarget]) {
        let file = section.file().index();
        let input = section.section().index();
        // SAFETY: `new` coupled every graph to the corresponding parsed file,
        // and all worklist nodes enter through `Live`, whose capability checks
        // the same file/section universe. `GcFileEdges` validated monotone,
        // in-range offsets at construction or cache decode.
        unsafe {
            let graph = *self.files.get_unchecked(file);
            let offsets = graph.offsets();
            let lo = *offsets.get_unchecked(input) as usize;
            let hi = *offsets.get_unchecked(input + 1) as usize;
            (
                graph.edges().get_unchecked(lo..hi),
                *self.targets.get_unchecked(file),
            )
        }
    }

    /// Prefetch the edge-list bounds `section` reads.
    #[inline]
    fn prefetch_offsets(self, section: InputSectionId) {
        if let Some(graph) = self.files.get(section.file().index())
            && let Some(offset) = graph.offsets().get(section.section().index() + 1)
        {
            prefetch_read(offset);
        }
    }

    /// Prefetch the first edges of `section` or, with `chase` (its edges
    /// already prefetched), the global targets its first edges name.
    #[inline]
    fn prefetch_edges(self, section: InputSectionId, chase: bool) {
        let file = section.file().index();
        let Some(graph) = self.files.get(file) else {
            return;
        };
        let input = section.section().index();
        let (Some(&lo), Some(&hi)) = (graph.offsets().get(input), graph.offsets().get(input + 1))
        else {
            return;
        };
        let Some(edges) = graph.edges().get(lo as usize..hi as usize) else {
            return;
        };
        if !chase {
            if let Some(edge) = edges.first() {
                prefetch_read(edge);
            }
            return;
        }
        let Some(targets) = self.targets.get(file) else {
            return;
        };
        for edge in edges.iter().take(8) {
            if let GcEdgeTarget::Global(index) = edge.target()
                && let Some(target) = targets.get(index)
            {
                prefetch_read(target);
            }
        }
    }
}

/// Each global's GC target, filled the first time any file's referenced-symbol
/// bitmap reaches it: most referenced globals (libc, runtime and common
/// helpers) are named by many files, and a hit skips the definition and the
/// defining symbol's section index, two dependent misses. Words: 0 unknown,
/// `NO_TARGET` for a global with no input section, else the `GcTarget`.
struct TargetCache(Vec<AtomicU64>);

const NO_TARGET: u64 = u64::MAX;

const _: () = assert!(
    std::mem::size_of::<u64>() == std::mem::size_of::<AtomicU64>()
        && std::mem::align_of::<u64>() == std::mem::align_of::<AtomicU64>()
);

impl TargetCache {
    fn new(len: usize) -> Self {
        // A zeroed vector comes from zeroed pages; only referenced globals'
        // words are touched.
        let mut words = std::mem::ManuallyDrop::new(vec![0u64; len]);
        let (pointer, length, capacity) = (words.as_mut_ptr(), words.len(), words.capacity());
        // SAFETY: AtomicU64 has u64's size, alignment and bit validity
        // (checked above), so the allocation is a valid Vec<AtomicU64> of the
        // same layout; `words` is never dropped.
        Self(unsafe { Vec::from_raw_parts(pointer.cast::<AtomicU64>(), length, capacity) })
    }

    #[inline]
    fn get(&self, key: usize, resolve: impl FnOnce() -> Option<InputSectionId>) -> GcTarget {
        let Some(slot) = self.0.get(key) else {
            return resolve().map_or(GcTarget(0), GcTarget::resolved);
        };
        match slot.load(Ordering::Relaxed) {
            0 => {
                let target = resolve().map_or(GcTarget(0), GcTarget::resolved);
                slot.store(
                    if target.0 == 0 { NO_TARGET } else { target.0 },
                    Ordering::Relaxed,
                );
                target
            }
            NO_TARGET => GcTarget(0),
            word => GcTarget(word),
        }
    }
}

/// `key_of` names a referenced global symbol's cache slot and its definition
/// (not read on a cache hit); `None` leaves the symbol without a target.
fn prepare_gc<'link, 'd, F>(
    storage: &'link LinkStorage,
    files: &[FileRef<'link>],
    pre: GcPre<'link>,
    keys: usize,
    key_of: F,
) -> GcEarly<'link>
where
    F: Fn(FileId, SymbolId) -> Option<(usize, &'d Definition)> + Sync,
{
    let live = Live::new(files);
    let mut worklist = Vec::new();
    let cache = TargetCache::new(keys);
    // DENSE packed table (one slot per referenced global, in bit order —
    // matching the dense indices the edge words carry). A couple of MB total,
    // so the drain's random lookups stay cache-resident.
    let targets: Vec<&'link [GcTarget]> = files
        .par_iter()
        .enumerate()
        .map(|(fi, obj)| {
            let nref = *pre.rank[fi].last().unwrap_or(&0) as usize;
            // SAFETY: nref counts set bits in this object's symbol bitmap, so
            // it cannot exceed the validated Sym table; GcTarget is smaller.
            let t: &'link mut [GcTarget] = storage.with_arena(|arena| {
                // SAFETY: `nref` is derived from the already validated edge
                // table for this object.
                unsafe { arena.slice_zeroed_trusted_len(nref) }
            });
            let referenced = || {
                pre.referenced[fi]
                    .iter()
                    .enumerate()
                    .flat_map(|(w, &bits)| {
                        std::iter::successors(Some(bits).filter(|&b| b != 0), |&b| {
                            Some(b & (b - 1)).filter(|&b| b != 0)
                        })
                        .map(move |b| w * 64 + b.trailing_zeros() as usize)
                    })
            };
            // Each referenced symbol's key is found `AHEAD` symbols early,
            // prefetching its cache slot and definition, and waits in a ring.
            const AHEAD: usize = 8;
            let lookup = |i: usize| {
                let (key, def) = (i < obj.symbols.len())
                    .then(|| {
                        key_of(
                            FileId::from_usize_unchecked(fi),
                            SymbolId::from_usize_unchecked(i),
                        )
                    })
                    .flatten()?;
                if let Some(slot) = cache.0.get(key) {
                    prefetch_read(slot);
                }
                prefetch_read(def);
                Some((key, def))
            };
            let mut ahead = referenced();
            let mut ring = [None; AHEAD];
            for slot in &mut ring {
                *slot = ahead.next().and_then(lookup);
            }
            let mut di = 0usize;
            for _ in referenced() {
                let next = ahead.next().and_then(lookup);
                if let Some((key, def)) = std::mem::replace(&mut ring[di % AHEAD], next) {
                    t[di] = cache.get(key, || definition_section(files, *def));
                }
                di += 1;
            }
            debug_assert_eq!(di, nref);
            &*t
        })
        .collect();
    // The cache's pages are released off the critical path.
    rayon::spawn(move || drop(cache));
    for &section in &pre.pinned {
        if live.mark(section) {
            worklist.push(section);
        }
    }
    GcEarly {
        pre,
        live,
        worklist,
        targets,
        fdes: ArmedFdes::default(),
    }
}

fn definition_section(files: &[FileRef], def: Definition) -> Option<InputSectionId> {
    let Definition::Section(r) = def else {
        return None;
    };
    files[r.file.index()]
        .sym_real_section(r.sym.index())
        .map(|section| InputSectionId::new(r.file, section))
}

/// Stage 1 of the staged gc, between resolve's phase 2 and its merge:
/// build the packed symbol->section target table from the phase-2 view
/// (object-file section definitions are final there), then mark the entry.
/// Callers must gate on no options that can alter definitions during
/// `resolve_finish`; those links initialize the same engine from the final
/// resolution in [`collect_after_resolve`]. `__start_/__stop_` roots and an
/// entry re-check are applied in `gc_finish`; marking is monotone, so late
/// roots reach the same fixpoint as early ones.
pub fn gc_early<'link>(
    storage: &'link LinkStorage,
    files: &[FileRef<'link>],
    mid: &bald_resolve_shards::ResolveMid<'link>,
    pre: GcPre<'link>,
    entry: &str,
) -> GcEarly<'link> {
    // Cache keys: shard-global slots, laid out shard after shard.
    let mut shard_base = Vec::with_capacity(mid.shard_out.len());
    let mut keys = 0usize;
    for shard in &mid.shard_out {
        shard_base.push(keys);
        keys += shard.globals.len();
    }
    let mut early = prepare_gc(storage, files, pre, keys, |file, symbol| {
        let obj = &files[file.index()];
        let local = symbol.index().checked_sub(obj.first_global)?;
        let (shard, index) = mid.def_slot(file.index(), local);
        Some((shard_base[shard] + index, mid.peek_def(file.index(), local)))
    });
    if let Some(&Definition::Section(r)) = mid.lookup_def(entry.as_bytes())
        && let Some(x) = files[r.file.index()].sym_real_section(r.sym.index())
        && early.live.mark(InputSectionId::new(r.file, x))
    {
        early.worklist.push(InputSectionId::new(r.file, x));
    }
    early
}

/// Expand one section's compact precomputed edge list, marking targets.
#[inline]
fn expand_pre(
    graph: GcGraphView<'_, '_>,
    live: &Live,
    section: InputSectionId,
    out: &mut Vec<InputSectionId>,
) {
    let file = section.file();
    let (edges, file_targets) = graph.section(section);
    for &edge in edges {
        let t = match edge.target() {
            GcEdgeTarget::Global(index) => {
                let Some(section) = file_targets.get(index).and_then(|target| target.section())
                else {
                    continue;
                };
                section
            }
            // Direct edges are section indices in the file being walked.
            GcEdgeTarget::Local(section) => InputSectionId::new(file, section),
        };
        if live.mark(t) {
            out.push(t);
        }
    }
}

/// Drain a worklist to its fixpoint over the compact edges.
fn drain_pre(graph: GcGraphView<'_, '_>, live: &Live, worklist: &mut Vec<InputSectionId>) {
    // Work-stealing traversal, no global rounds: level-synchronous rounds
    // are bound by their barriers and by edge-chasing latency, not by core
    // count. Each task expands a batch and spawns its successors, so a worker
    // that finds new nodes keeps going instead of waiting for a round.
    // `live.mark` is an atomic test-and-set and `expand_pre` pushes only what
    // it newly marked, so no node is ever expanded twice and the scope ends
    // exactly at the fixpoint. The live set is a reachability closure, so
    // traversal order cannot change it.
    const BATCH: usize = 64;
    if worklist.is_empty() {
        return;
    }
    fn go<'sc, 'link: 'sc>(
        sc: &rayon::Scope<'sc>,
        graph: GcGraphView<'sc, 'link>,
        live: &'sc Live,
        mut batch: Vec<InputSectionId>,
    ) {
        loop {
            let mut found = Vec::new();
            // Each section's edge bounds, then its edges, then the global
            // targets they name are prefetched ahead of its expansion.
            for (index, &section) in batch.iter().enumerate() {
                if let Some(&ahead) = batch.get(index + 8) {
                    graph.prefetch_offsets(ahead);
                }
                if let Some(&ahead) = batch.get(index + 4) {
                    graph.prefetch_edges(ahead, false);
                }
                expand_pre(graph, live, section, &mut found);
            }
            if found.is_empty() {
                return;
            }
            // Hand off all but one batch; carry on with the rest on this
            // worker, which keeps a deep narrow chase spawn-free.
            while found.len() > BATCH {
                let tail = found.split_off(found.len() - BATCH);
                sc.spawn(move |sc| go(sc, graph, live, tail));
            }
            batch = found;
        }
    }
    let seed = std::mem::take(worklist);
    rayon::scope(|sc| {
        for chunk in seed.chunks(BATCH) {
            let batch = chunk.to_vec();
            sc.spawn(move |sc| go(sc, graph, live, batch));
        }
    });
}

/// Apply the conditional FDE edges (live function -> its LSDA chain) and
/// re-drain until nothing changes.
fn fde_fixpoint(
    graph: GcGraphView<'_, '_>,
    live: &Live,
    fdes: &ArmedFdes,
    worklist: &mut Vec<InputSectionId>,
) {
    loop {
        // Millions of FDEs may be rescanned each round. Marking
        // is an atomic test-and-set and the live set is a closure, so the
        // scan order cannot change the result.
        let found: Vec<InputSectionId> = fdes
            .groups
            .par_iter()
            .flat_map_iter(|group| {
                group.fdes.iter().flat_map(move |fde| {
                    let start = fde.lsda_start as usize;
                    let end = start + fde.lsda_len as usize;
                    let lsdas: &[InputSectionId] = if live.get(fde.func) {
                        &group.lsdas[start..end]
                    } else {
                        &[]
                    };
                    lsdas.iter().copied().filter(|&target| live.mark(target))
                })
            })
            .collect();
        if found.is_empty() {
            break;
        }
        worklist.extend(found);
        drain_pre(graph, live, worklist);
    }
}

/// Stage 2 of the staged gc: arm the FDE skeletons and run the mark to a
/// fixpoint. Touches only gc-owned state (the target table was copied out
/// in `gc_early`), so it runs CONCURRENTLY with `resolve_finish` — the
/// drain's poorly-parallel frontier fills the merge's spare capacity.
pub fn gc_drain(early: &mut GcEarly<'_>, files: &[FileRef<'_>]) {
    let GcEarly {
        pre,
        live,
        worklist,
        targets,
        fdes,
    } = early;
    let pre: &GcPre = pre;
    let graph = GcGraphView::new(pre, targets, files);
    let (armed, ()) = rayon::join(
        || {
            let tof = |file: FileId, symbol: SymbolId| -> Option<InputSectionId> {
                let obj = &files[file.index()];
                let i = symbol.index();
                obj.symbols.get(i)?;
                if i < obj.first_global {
                    return obj
                        .sym_real_section(i)
                        .map(|section| InputSectionId::new(file, section));
                }
                // FDE skeletons carry RAW symbol indices; the table is
                // dense, so translate through the referenced-bit rank.
                let f = file.index();
                let di = dense_idx(pre.referenced[f], pre.rank[f], i) as usize;
                targets[f].get(di).and_then(|target| target.section())
            };
            let mut armed = arm_fdes(pre, files, &tof);
            armed.groups.extend(link_order_edges(files));
            armed
        },
        || {
            drain_pre(graph, live, worklist);
        },
    );
    *fdes = armed;
    fde_fixpoint(graph, live, fdes, worklist);
}

/// SHF_LINK_ORDER sections (`__patchable_function_entries`, 32-bit ARM's
/// `.ARM.exidx`) hang off the section they describe the way an LSDA hangs
/// off an FDE: a live section keeps its dependents (and what they refer
/// to) alive, and a dependent alone keeps nothing — as in lld, whose
/// `__start_`/`__stop_` roots skip them too.
fn link_order_edges(files: &[FileRef]) -> Vec<ArmedFdeGroup> {
    const SHT_ARM_EXIDX: u32 = 0x7000_0001;
    files
        .par_iter()
        .enumerate()
        // The parse noted which files have any; old ARM objects may leave
        // `.ARM.exidx` without the flag.
        .filter(|(_, obj)| obj.may_have_link_order || obj.e_machine == bald_elf_types::EM_ARM)
        .filter_map(|(fi, obj)| {
            let file = FileId::from_usize_unchecked(fi);
            let mut group = ArmedFdeGroup {
                fdes: Vec::new(),
                lsdas: Vec::new(),
            };
            for (index, section) in obj.sections.iter().enumerate() {
                // The dense class answers for the (many) unallocated
                // sections without their headers.
                if obj.sec_class.get(index).is_some_and(|class| !class.alloc()) {
                    continue;
                }
                let link = section.sh_link as usize;
                let dependent =
                    section.sh_flags & SHF_LINK_ORDER != 0 || section.sh_type == SHT_ARM_EXIDX;
                if !dependent || link == 0 || link >= obj.sections.len() {
                    continue;
                }
                group.fdes.push(Fde {
                    func: InputSectionId::new(file, SectionId::from_usize_unchecked(link)),
                    lsda_start: group.lsdas.len() as u32,
                    lsda_len: 1,
                });
                group.lsdas.push(InputSectionId::new(
                    file,
                    SectionId::from_usize_unchecked(index),
                ));
            }
            (!group.fdes.is_empty()).then_some(group)
        })
        .collect()
}

/// Inputs used to apply final-resolution roots and sweep the compact mark.
pub struct GcInputs<'a, 'link> {
    pub files: &'a [FileRef<'link>],
    pub resolution: &'a Resolution<'link>,
    pub discarded: &'a mut [Option<Vec<bool>>],
    pub entry: &'a str,
    pub undefined: &'a [String],
    pub keep_exported: bool,
    /// The globals named by what input shared libraries reference or
    /// define. Without `keep_exported`, their regular definitions are the
    /// exports an executable must keep (`malloc` that libc calls back into).
    pub dynamic_globals: &'a [Option<GlobalId>],
    pub version_script: Option<&'a bald_version_script::VersionScript>,
    /// `--dynamic-list`/`--export-dynamic-symbol`: roots without `keep_exported`.
    pub dynamic_list: Option<&'a bald_version_script::DynamicList>,
    /// `-z start-stop-gc`: `__start_`/`__stop_` references keep nothing.
    pub start_stop_gc: bool,
    pub script: Option<&'a bald_script_sections::Sections>,
}

/// Run the compact GC engine after symbol resolution for links whose options
/// can change definitions during `resolve_finish` (`--defsym`, aliases, and
/// `--just-symbols`). Ordinary links use [`gc_early`] to overlap the same
/// engine's mark with the resolution tail.
pub fn collect_after_resolve<'link>(
    storage: &'link LinkStorage,
    pre: GcPre<'link>,
    inputs: GcInputs<'_, 'link>,
) -> Option<Vec<MergeRoot>> {
    let files = inputs.files;
    let resolution = inputs.resolution;
    let keys = resolution.globals.len();
    let mut early = prepare_gc(storage, files, pre, keys, |file, symbol| {
        let obj = &files[file.index()];
        let global = symbol.index().checked_sub(obj.first_global)?;
        let global_index = *resolution.file_globals.get(file.index())?.get(global)?;
        let def = &resolution.globals.get(global_index.index())?.def;
        Some((global_index.index(), def))
    });
    gc_drain(&mut early, files);
    gc_finish(early, inputs)
}

/// Stage 3 of the staged gc, after `resolve_finish`: apply the roots only
/// the final resolution can name (`__start_/__stop_` encapsulation targets,
/// an entry defined via alias), re-drain — monotone marking makes the late
/// application converge to the same fixpoint — and sweep dead sections
/// into the discard masks.
pub fn gc_finish<'link>(
    early: GcEarly<'link>,
    inputs: GcInputs<'_, 'link>,
) -> Option<Vec<MergeRoot>> {
    let GcInputs {
        files,
        resolution,
        discarded,
        entry,
        undefined,
        keep_exported,
        dynamic_globals,
        version_script,
        dynamic_list,
        start_stop_gc,
        script,
    } = inputs;
    // Resolve records the (rare) start/stop encapsulation globals as it
    // defines them, so this reads a short list instead of scanning every
    // global in the link.
    let start_stop_roots: Vec<&[u8]> = resolution
        .start_stop_defined
        .iter()
        .map(|&gi| &resolution.globals[gi.index()])
        .filter(|g| !start_stop_gc && matches!(g.def, Definition::LinkerDefined))
        .filter_map(|g| bald_resolve_types::start_stop_target(g.name))
        .collect();
    let mut late_roots: Vec<InputSectionId> = if keep_exported {
        exported_section_roots(files, resolution, version_script)
    } else {
        let mut roots = dynamic_reference_roots(files, resolution, dynamic_globals);
        if let Some(list) = dynamic_list {
            roots.extend(dynamic_list_roots(files, resolution, list));
        }
        roots
    };
    if let Some(sc) = script {
        late_roots.extend(script_keep_roots(files, sc));
    }
    if !start_stop_roots.is_empty() {
        let ssr = &start_stop_roots;
        // The parse measured every section's name: a length no start/stop
        // name has rules the section out from the dense length table alone,
        // without reading its header or name.
        let mut lengths = 0u64;
        for name in ssr {
            lengths |= 1u64 << name.len().min(63);
        }
        let may_match = |length: Option<usize>| {
            length.is_none_or(|length| lengths & 1u64 << length.min(63) != 0)
        };
        late_roots.extend(
            files
                .par_iter()
                .enumerate()
                .flat_map_iter(|(fi, obj)| {
                    // The length test, then SHF_ALLOC from the dense class
                    // table: the unmeasured relocation and symbol tables pass
                    // the length test and are never allocated.
                    let candidate = move |si: usize| {
                        let shdr = obj.sections.get(si)?;
                        (obj.sec_name_lens
                            .get(si)
                            .is_none_or(|length| may_match(length.get()))
                            && obj
                                .sec_class
                                .get(si)
                                .map_or(shdr.sh_flags & SHF_ALLOC != 0, |class| class.alloc()))
                        .then_some(shdr)
                    };
                    // Sparse candidates defeat the hardware prefetcher: each
                    // section's test runs `AHEAD` sections early, prefetching
                    // a candidate's header, and its result waits in a ring.
                    const AHEAD: usize = 8;
                    let mut ring = [false; AHEAD];
                    for (si, slot) in ring.iter_mut().enumerate() {
                        *slot = candidate(si).inspect(|shdr| prefetch_read(*shdr)).is_some();
                    }
                    (0..obj.sections.len()).filter_map(move |si| {
                        let ahead = candidate(si + AHEAD);
                        if let Some(shdr) = ahead {
                            prefetch_read(shdr);
                        }
                        let here = std::mem::replace(&mut ring[si % AHEAD], ahead.is_some());
                        let shdr = obj.sections.get(si).filter(|_| here)?;
                        (shdr.sh_flags & SHF_LINK_ORDER == 0
                            && ssr.contains(&obj.section_name(shdr)))
                        .then_some(InputSectionId::from_usize_unchecked(fi, si))
                    })
                })
                .collect::<Vec<_>>(),
        );
    }
    // The entry may have been defined by the finish tail (e.g. a --defsym
    // alias copying a section definition) — cheap to re-check.
    // -u/--undefined/--require-defined is both an archive-extraction request
    // and a GC root. Extraction happens before this phase; retain the selected
    // definition and everything reachable from it just like the entry point.
    for name in std::iter::once(entry).chain(undefined.iter().map(String::as_str)) {
        if let Some(g) = resolution.lookup(name.as_bytes())
            && let Definition::Section(r) = g.def
            && let Some(x) = files[r.file.index()].sym_real_section(r.sym.index())
        {
            late_roots.push(InputSectionId::new(r.file, x));
        }
    }
    let GcEarly {
        pre,
        live,
        mut worklist,
        targets,
        fdes,
    } = early;
    let mut changed = false;
    for section in late_roots {
        if live.mark(section) {
            worklist.push(section);
            changed = true;
        }
    }
    if changed {
        let graph = GcGraphView::new(&pre, &targets, files);
        drain_pre(graph, &live, &mut worklist);
        fde_fixpoint(graph, &live, &fdes, &mut worklist);
    }
    sweep_pre(&pre, &live, files, discarded);
    Some(merge_roots_from_pre(&pre, discarded))
}
