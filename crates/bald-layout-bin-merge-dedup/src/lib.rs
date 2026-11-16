//! SHF_MERGE prescanning and initial fragment deduplication.

use anyhow::Result;
use bald_cardinality::Cardinality;
use bald_layout_bin_merge_core::long_table::Table as LongTable;
use bald_merge_radix::{OrderedRadix, PreparedOffsetMap};
use hashbrown::HashTable;
use rayon::prelude::*;

use bald_elf_types::SHF_ALLOC;
use bald_input_cache_format::MergeScanSec;
use bald_input_cache_state::{CacheHandles, CacheRecorder};
use bald_input_cache_store::record_mergescan_batch;
use bald_input_storage::LinkStorage;
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_bin_classify::{PreClass, PreSec};
use bald_layout_bin_merge_core::{
    DEDUP_OWNED, DedupEntry, DedupScans, FragOrder, LARGE_MERGE_OFFSETS, LARGE_MERGE_SHARDS, MergeInputId, ORDER_LONG,
    ORDER_SHARD_BITS, SMALL_MERGE_OFFSETS, SMALL_MERGE_SHARDS, ScanSec, ScannedSections, ScannedSectionsAny,
    dedup_fragment_slice, dedup_fragment_slice_long,
};
use bald_layout_bin_merge_scan::{MergePipeline, scan_merge_sections_dispatch, scan_merge_sections_dispatch_pipelined};
use bald_layout_bin_names::{OrphanNaming, decompressed_debug_suffix, output_name};
use bald_layout_merge_types::{MergeFrag, MergeWrite};
use bald_parallel_write::{SharedInit, UninitVec, assume_init_mut};

/// The SHF_MERGE fragment scan, runnable ahead of binning (opaque: the
/// fragment tables are keyed to the merge-input order both sides derive
/// identically from the classification pre-pass).
pub struct Prescanned<'link> {
    pub merge_inputs: Vec<InputSectionId>,
    pub dedup: PreDedup<'link>,
    /// The per-section scans behind `dedup`, kept so a later subset of the
    /// inputs (ICF folds drop some) is deduplicated without rescanning.
    scans: Option<RetainedScans<'link>>,
}

enum RetainedScans<'link> {
    Small(ScannedSections<'link, SMALL_MERGE_OFFSETS>),
    Large(ScannedSections<'link, LARGE_MERGE_OFFSETS>),
}

/// The light per-section scan records (slices into the link arena), for
/// `Prescanned::scans`.
fn retain_scans<'link>(scanned: &ScannedSectionsAny<'link>) -> RetainedScans<'link> {
    fn copy<'link, const OFFSETS: usize>(scanned: &ScannedSections<'link, OFFSETS>) -> ScannedSections<'link, OFFSETS> {
        // Cache hits were recorded by the first pass; a reuse records nothing.
        ScannedSections {
            sections: scanned.sections.iter().map(|&(sec, _, hashed2, order)| (sec, false, hashed2, order)).collect(),
            representatives: scanned.representatives.clone(),
            estimates: None,
        }
    }
    match scanned {
        ScannedSectionsAny::Small(scanned) => RetainedScans::Small(copy(scanned)),
        ScannedSectionsAny::Large(scanned) => RetainedScans::Large(copy(scanned)),
    }
}

/// `scanned` restricted to `keep` (ascending positions in its inputs). A
/// whole-section alias whose representative was dropped moves to the first
/// kept member of its class.
fn subset_scans<'link, const OFFSETS: usize>(
    scanned: ScannedSections<'link, OFFSETS>,
    keep: &[usize],
) -> ScannedSections<'link, OFFSETS> {
    // The new position of each class's first kept member; a class's
    // representative precedes its other members.
    let mut first = vec![usize::MAX; scanned.representatives.len()];
    let mut representatives = Vec::with_capacity(keep.len());
    for (new, &old) in keep.iter().enumerate() {
        let class = scanned.representatives[old].index();
        if first[class] == usize::MAX {
            first[class] = new;
        }
        representatives.push(MergeInputId::from_usize_unchecked(first[class]));
    }
    ScannedSections {
        sections: keep.iter().map(|&old| scanned.sections[old]).collect(),
        representatives,
        estimates: None,
    }
}

impl<'link> Prescanned<'link> {
    /// Rebuild ordinals after GC removes whole inputs. The original scans
    /// already recorded cache metadata; recording twice can mix shard widths.
    pub fn reconcile(
        self,
        storage: &'link LinkStorage,
        cache: CacheRecorder<'link>,
        files: &[FileRef<'link>],
        inputs: &[InputSectionId],
        naming: OrphanNaming,
    ) -> Result<PreDedup<'link>> {
        let Self { merge_inputs, dedup, scans } = self;
        if merge_inputs == inputs {
            return Ok(dedup);
        }
        drop(dedup);
        if let Some(scans) = scans {
            // Removal only (ICF folds): reuse the scans in input order.
            let mut keep = Vec::with_capacity(inputs.len());
            let mut at = 0;
            for input in inputs {
                while at < merge_inputs.len() && merge_inputs[at] != *input {
                    at += 1;
                }
                if at == merge_inputs.len() {
                    break;
                }
                keep.push(at);
                at += 1;
            }
            if keep.len() == inputs.len() {
                let scanned = match scans {
                    RetainedScans::Small(scans) => ScannedSectionsAny::Small(subset_scans(scans, &keep)),
                    RetainedScans::Large(scans) => ScannedSectionsAny::Large(subset_scans(scans, &keep)),
                };
                return record_and_dedup(storage, CacheHandles::new(None).recorder(), files, inputs, scanned, naming);
            }
        }
        let scanned = scan_merge_sections_dispatch(storage, cache.read(), files, inputs, naming.relocatable)?;
        record_and_dedup(storage, CacheHandles::new(None).recorder(), files, inputs, scanned, naming)
    }
}

/// Index of one canonical output name within an SHF_MERGE dedup pass.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MergeNameId(u32);

impl MergeNameId {
    #[inline(always)]
    pub const fn from_usize_unchecked(value: usize) -> Self {
        debug_assert!(value <= u32::MAX as usize);
        Self(value as u32)
    }

    #[inline]
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

const _: [(); std::mem::size_of::<u32>()] = [(); std::mem::size_of::<MergeNameId>()];

/// Preserve file/section order in both ordinary and pipelined prescans.
/// `discarded`, when given, drops the merge sections GC swept since the
/// classification.
fn collect_merge_inputs(pre: &PreClass, discarded: Option<&[Option<Vec<bool>>]>) -> Vec<InputSectionId> {
    // Per file in parallel (Chrome: millions of active sections), then in order.
    let per_file: Vec<Vec<InputSectionId>> = (pre.per_file.par_iter().enumerate())
        .map(|(fi, pfile)| {
            let mask = discarded.and_then(|discarded| discarded[fi].as_deref());
            (pfile.active.iter())
                .filter(|&(shndx, class)| matches!(class, PreSec::Merge) && !mask.is_some_and(|mask| mask[shndx]))
                .map(|(shndx, _)| InputSectionId::from_usize_unchecked(fi, shndx))
                .collect()
        })
        .collect();
    per_file.concat()
}

/// Scan AND dedup merge fragments from the pre-pass alone — for gc links
/// this runs CONCURRENTLY with the gc mark. Its scan and initial dedup depend
/// only on input contents; the completed mark is applied to those fragment
/// maps later.
pub fn prescan_merge<'link>(
    storage: &'link LinkStorage,
    cache_session: CacheRecorder<'link>,
    files: &[FileRef<'link>],
    pre: &PreClass,
) -> Result<Prescanned<'link>> {
    prescan_merge_inputs(storage, cache_session, files, pre, collect_merge_inputs(pre, None))
}

fn prescan_merge_inputs<'link>(
    storage: &'link LinkStorage,
    cache_session: CacheRecorder<'link>,
    files: &[FileRef<'link>],
    pre: &PreClass,
    merge_inputs: Vec<InputSectionId>,
) -> Result<Prescanned<'link>> {
    let scanned =
        scan_merge_sections_dispatch(storage, cache_session.read(), files, &merge_inputs, pre.naming.relocatable)?;
    let scans = Some(retain_scans(&scanned));
    let dedup = record_and_dedup(storage, cache_session, files, &merge_inputs, scanned, pre.naming)?;
    Ok(Prescanned { merge_inputs, dedup, scans })
}

/// `prescan_merge` using fragment scans prepared beside archive parsing when
/// available. The global, order-sensitive dedup remains exactly where it was.
pub fn prescan_merge_pipelined<'link>(
    storage: &'link LinkStorage,
    cache_session: CacheRecorder<'link>,
    files: &[FileRef<'link>],
    pre: &PreClass,
    loaded_indices: &[usize],
    pipeline: &MergePipeline<'link>,
) -> Result<Prescanned<'link>> {
    let merge_inputs = collect_merge_inputs(pre, None);
    prescan_merge_pipelined_inputs(storage, cache_session, files, pre, (loaded_indices, pipeline), merge_inputs)
}

fn prescan_merge_pipelined_inputs<'link>(
    storage: &'link LinkStorage,
    cache_session: CacheRecorder<'link>,
    files: &[FileRef<'link>],
    pre: &PreClass,
    (loaded_indices, pipeline): (&[usize], &MergePipeline<'link>),
    merge_inputs: Vec<InputSectionId>,
) -> Result<Prescanned<'link>> {
    let scanned = scan_merge_sections_dispatch_pipelined(
        storage,
        cache_session.read(),
        files,
        &merge_inputs,
        pre.naming.relocatable,
        loaded_indices,
        pipeline,
    )?;
    let scans = Some(retain_scans(&scanned));
    let dedup = record_and_dedup(storage, cache_session, files, &merge_inputs, scanned, pre.naming)?;
    Ok(Prescanned { merge_inputs, dedup, scans })
}

/// `prescan_merge`, or `prescan_merge_pipelined` given archive parsing's
/// loaded indices and fragment scans.
pub fn prescan_merge_with<'link>(
    storage: &'link LinkStorage,
    cache_session: CacheRecorder<'link>,
    files: &[FileRef<'link>],
    pre: &PreClass,
    pipeline: Option<(&[usize], &MergePipeline<'link>)>,
    discarded: &[Option<Vec<bool>>],
) -> Result<Prescanned<'link>> {
    let merge_inputs = collect_merge_inputs(pre, Some(discarded));
    match pipeline {
        Some(pipeline) => prescan_merge_pipelined_inputs(storage, cache_session, files, pre, pipeline, merge_inputs),
        None => prescan_merge_inputs(storage, cache_session, files, pre, merge_inputs),
    }
}

/// Hand the pass's scan tables to the warm-relink cache in ONE batch, then
/// drop the per-section cache-hit flags. Every caller of
/// `scan_merge_sections` funnels through here, so the recording is always
/// the batched (single lock pair) form.
fn record_and_strip<'link, const OFFSETS: usize>(
    cache_session: CacheRecorder<'link>,
    files: &[FileRef<'link>],
    merge_inputs: &[InputSectionId],
    scanned: ScannedSections<'link, OFFSETS>,
) -> DedupScans<'link, OFFSETS> {
    record_mergescan_batch(
        cache_session,
        merge_inputs.iter().zip(scanned.sections.iter()).map(|(&section, &(sec, hit, hashed2, _))| {
            (
                files[section.file().index()].cache_record,
                MergeScanSec {
                    shndx: section.section(),
                    nfrags: sec.0.len() as u32,
                    offsets: bytemuck::cast_slice(&sec.1[..]),
                    frags: bytemuck::cast_slice(sec.0),
                    hashed2,
                },
                hit,
            )
        }),
    );
    DedupScans {
        hashed2: scanned.sections.iter().all(|&(_, _, hashed2, _)| hashed2),
        orders: scanned.sections.iter().map(|&(_, _, _, order)| order).collect(),
        sections: scanned.sections.into_iter().map(|(sec, _, _, _)| sec).collect(),
        representatives: scanned.representatives,
        estimates: scanned.estimates,
    }
}

pub fn record_and_dedup<'link>(
    storage: &'link LinkStorage,
    cache_session: CacheRecorder<'link>,
    files: &[FileRef<'link>],
    merge_inputs: &[InputSectionId],
    scanned: ScannedSectionsAny<'link>,
    naming: OrphanNaming,
) -> Result<PreDedup<'link>> {
    match scanned {
        ScannedSectionsAny::Small(scanned) => {
            let scans = record_and_strip(cache_session, files, merge_inputs, scanned);
            Ok(PreDedup::Small(dedup_frags::<SMALL_MERGE_SHARDS, SMALL_MERGE_OFFSETS>(
                storage,
                files,
                merge_inputs,
                scans,
                naming,
            )?))
        }
        ScannedSectionsAny::Large(scanned) => {
            let scans = record_and_strip(cache_session, files, merge_inputs, scanned);
            Ok(PreDedup::Large(dedup_frags::<LARGE_MERGE_SHARDS, LARGE_MERGE_OFFSETS>(
                storage,
                files,
                merge_inputs,
                scans,
                naming,
            )?))
        }
    }
}

/// A name group's cold header identity; MBIND uses the tuple's former padding.
#[derive(Clone, Copy)]
pub struct MergeMetadata {
    pub flags: u64,
    pub kind: u32,
    /// Zero for ordinary groups, otherwise node+1 and permission identity.
    pub mbind: u32,
}
const _: [(); 16] = [(); std::mem::size_of::<MergeMetadata>()];

/// Everything about SHF_MERGE dedup that depends only on section CONTENT:
/// the fragment scan results, and the sharded first-occurrence dedup with
/// offsets local to (canonical output name, shard). Resolution-independent
/// and gc-invariant, so it runs inside resolve's window (non-gc links) or
/// the gc mark (gc links); binning's serial tail only interns the output
/// sections and rebases the shard-local offsets. Keying the dedup groups by
/// canonical output name matches keying by output section, because
/// `get_sec` interns purely by name.
pub struct PreDedupN<'link, const OFFSETS: usize> {
    pub scanned: Vec<ScanSec<'link, OFFSETS>>,
    /// Each section's fragment order, when its scan recorded one.
    pub orders: Vec<FragOrder<'link>>,
    /// Canonical output names in first-occurrence (command-line) order —
    /// the same order the tail's get_sec calls intern them.
    pub names: Vec<&'link [u8]>,
    /// First-seen (sh_flags, sh_type) per name — what get_sec creation saw.
    pub name_meta: Vec<MergeMetadata>,
    /// Max input alignment per name.
    pub name_align: Vec<u64>,
    /// Name index per merge input.
    pub sec_ni: Vec<MergeNameId>,
    pub representatives: Vec<MergeInputId>,
    /// Dense fragment tables owned by whole-section representatives.
    pub frag_tables: Vec<&'link mut [MergeFrag]>,
    /// Fragment-table identity for every merge input; aliases name their
    /// representative's table directly.
    pub frag_table_of: Vec<FragTableId>,
    /// Representative input section owning each dense fragment table.
    pub frag_table_sections: Vec<MergeInputId>,
    /// Every representative fragment's dedup result in scan order (see
    /// `DEDUP_OWNED`); table `t` owns `results[result_start[t]..result_start[t + 1]]`.
    pub results: Vec<u32>,
    pub result_start: Vec<usize>,
    /// Tables left empty until `expand_results` can add their shard bases.
    /// Only names without an allocated section are deferred, and section GC
    /// never reads those.
    pub deferred: Vec<bool>,
    pub shards: Vec<ShardDedup<'link>>,
    pub many_merge_frags: bool,
    /// Use the two-level u16/u32 fragment radix for the giant duplicate-heavy
    /// route selected by `long_compare`; ordinary maps keep the faster-to-build
    /// flat u32 representation.
    pub compact_merge_radix: bool,
}

impl<const OFFSETS: usize> PreDedupN<'_, OFFSETS> {
    #[inline]
    pub fn fragments(&self, input: usize) -> &[MergeFrag] {
        self.frag_tables[self.frag_table_of[input].index()]
    }
}

/// Expand one table's scan-order dedup results into original fragment order,
/// adding each shard's base. One worker fills the whole table in a burst, so
/// each cache line is written once rather than once per shard.
pub fn expand_results<'link, const SHARDS: usize, const OFFSETS: usize>(
    storage: &'link LinkStorage,
    (scan, offsets): ScanSec<'link, OFFSETS>,
    results: &[u32],
    bases: [u32; SHARDS],
) -> &'link mut [MergeFrag] {
    debug_assert_eq!(OFFSETS, SHARDS + 1);
    debug_assert_eq!(scan.len(), results.len());
    let slots = storage.with_arena(|arena| arena.slice_uninit::<MergeFrag>(scan.len()));
    for (sh, &base) in bases.iter().enumerate() {
        let range = offsets[sh] as usize..offsets[sh + 1] as usize;
        for (fragment, &result) in scan[range.clone()].iter().zip(&results[range]) {
            slots[fragment.fi.index()].write(MergeFrag {
                discarded: false,
                in_off: fragment.in_off,
                out_off: (result & !DEDUP_OWNED) + base,
                len: fragment.len,
                owned: result & DEDUP_OWNED != 0,
                shard: sh as u8,
            });
        }
    }
    // SAFETY: a representative scan lists every fragment index exactly once.
    unsafe { assume_init_mut(slots) }
}

/// `expand_results` for a scan that recorded its fragment order: one pass
/// in fragment order, reading each shard's results as a stream and the scan
/// record only for a fragment too long for its order entry. The shard-order
/// form re-read every 28-byte record and scattered its writes. The same pass
/// builds the table's lookup radix, which a later pass would reread it for.
pub fn expand_ordered<'link, const SHARDS: usize, const OFFSETS: usize>(
    storage: &'link LinkStorage,
    (scan, offsets): ScanSec<'link, OFFSETS>,
    order: &[u16],
    results: &[u32],
    bases: [u32; SHARDS],
    compact_radix: bool,
) -> (&'link [MergeFrag], PreparedOffsetMap<'link>) {
    debug_assert_eq!(OFFSETS, SHARDS + 1);
    debug_assert!(SHARDS == 1 << ORDER_SHARD_BITS);
    let mut radix = OrderedRadix::new(compact_radix, order.len());
    debug_assert_eq!(scan.len(), order.len());
    let slots = storage.with_arena(|arena| arena.slice_uninit::<MergeFrag>(order.len()));
    let mut cursor = [0u32; SHARDS];
    cursor.copy_from_slice(&offsets[..SHARDS]);
    let mut in_off = 0u32;
    for (fragment, (slot, &entry)) in slots.iter_mut().zip(order).enumerate() {
        radix.push(fragment as u32, in_off);
        let sh = usize::from(entry) & (SHARDS - 1);
        let pos = cursor[sh] as usize;
        cursor[sh] += 1;
        let short = entry >> ORDER_SHARD_BITS;
        let len = if short == ORDER_LONG { scan[pos].len } else { u32::from(short) };
        let result = results[pos];
        slot.write(MergeFrag {
            discarded: false,
            in_off,
            out_off: (result & !DEDUP_OWNED) + bases[sh],
            len,
            owned: result & DEDUP_OWNED != 0,
            shard: sh as u8,
        });
        in_off += len;
    }
    // SAFETY: the loop wrote every slot.
    let frags = unsafe { assume_init_mut(slots) };
    (frags, radix.finish(storage))
}

/// Fragment 0 of a table `expand_results` would build, without building it.
/// Each shard's run is in fragment order, so fragment 0 heads one of them.
pub fn first_result<const SHARDS: usize, const OFFSETS: usize>(
    (scan, offsets): ScanSec<'_, OFFSETS>,
    results: &[u32],
    bases: [u32; SHARDS],
) -> Option<MergeFrag> {
    (0..SHARDS).find_map(|sh| {
        let at = offsets[sh] as usize;
        let fragment = scan[at..offsets[sh + 1] as usize].first()?;
        (fragment.fi.index() == 0).then(|| MergeFrag {
            discarded: false,
            in_off: fragment.in_off,
            out_off: (results[at] & !DEDUP_OWNED) + bases[sh],
            len: fragment.len,
            owned: results[at] & DEDUP_OWNED != 0,
            shard: sh as u8,
        })
    })
}

#[repr(transparent)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FragTableId(u32);

impl FragTableId {
    #[inline]
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

const _: [(); 4] = [(); std::mem::size_of::<FragTableId>()];

pub struct ShardDedup<'link> {
    /// Deduped bytes per canonical output name.
    pub sizes: Vec<u64>,
    /// The largest fragment alignment per canonical output name: the
    /// shard's region needs that much, not the output section's.
    pub aligns: Vec<u64>,
    /// Unique fragments in monotonically increasing shard-local output
    /// order, split by canonical output name. Kept only for large links.
    pub writes: Option<Vec<Vec<MergeWrite<'link>>>>,
}

pub enum PreDedup<'link> {
    Small(PreDedupN<'link, SMALL_MERGE_OFFSETS>),
    Large(PreDedupN<'link, LARGE_MERGE_OFFSETS>),
}

impl PreDedup<'_> {
    /// Deduplicated bytes over every output name, before fragment GC.
    pub fn merged_bytes(&self) -> u64 {
        let shards = match self {
            Self::Small(pd) => &pd.shards,
            Self::Large(pd) => &pd.shards,
        };
        shards.iter().flat_map(|shard| shard.sizes.iter()).sum()
    }
}

/// Merge inputs per chunk of the parallel header pass.
const NAME_CHUNK: usize = 1024;

/// One canonical output name as one chunk of merge inputs first saw it.
struct NameStats<'link> {
    name: &'link [u8],
    /// First-seen (sh_flags, sh_type) — what get_sec creation saw.
    meta: MergeMetadata,
    align: u64,
    /// Fragments and bytes of whole-section representatives.
    frags: usize,
    bytes: u64,
    /// Some contributing section is SHF_ALLOC, so section GC may filter it.
    alloc: bool,
}

#[inline]
fn same_name(a: &[u8], b: &[u8]) -> bool {
    std::ptr::eq(a, b) || a == b
}

/// Phase 2 of SHF_MERGE dedup, minus anything that needs the outsec table:
/// group merge inputs by canonical output name, then dedup fragments
/// sharded by hash — each shard walks its pre-bucketed slice of every
/// section in global (section, fragment) order and assigns SHARD-LOCAL
/// offsets in first-occurrence order, so ownership and layout are
/// functions of the input alone, not of scheduling.
fn dedup_frags<'link, const SHARDS: usize, const OFFSETS: usize>(
    storage: &'link LinkStorage,
    files: &[FileRef<'link>],
    merge_inputs: &[InputSectionId],
    scans: DedupScans<'link, OFFSETS>,
    naming: OrphanNaming,
) -> Result<PreDedupN<'link, OFFSETS>> {
    debug_assert_eq!(OFFSETS, SHARDS + 1);
    let DedupScans { sections: scanned, orders, representatives, estimates: scan_estimates, hashed2 } = scans;
    let nsec = merge_inputs.len();
    // Each section's header, name and bytes are cold: read them in parallel
    // (Chrome has a quarter of a million merge inputs). Each chunk interns
    // its names locally; merging the chunks' short lists in order then
    // interns them in first-occurrence order without a serial walk over
    // every section.
    let mut sec_align = vec![0u64; nsec];
    let mut merge_data: Vec<&'link [u8]> = vec![&[]; nsec];
    let mut sec_local = vec![0u32; nsec];
    let chunk_names: Vec<Vec<NameStats<'link>>> = sec_align
        .par_chunks_mut(NAME_CHUNK)
        .zip(merge_data.par_chunks_mut(NAME_CHUNK))
        .zip(sec_local.par_chunks_mut(NAME_CHUNK))
        .enumerate()
        .map(|(chunk, ((aligns, data), locals))| {
            let mut stats: Vec<NameStats<'link>> = Vec::new();
            for k in 0..aligns.len() {
                let si = chunk * NAME_CHUNK + k;
                let section = merge_inputs[si];
                let obj = &files[section.file().index()];
                let shdr = &obj.sections[section.section().index()];
                // output_name yields canonical constants for almost every
                // merge section, so the pointer fast path resolves repeats;
                // the content compare keeps two spellings of one name in one
                // group (the dedup below MUST group exactly as get_sec's
                // by-content map will).
                // A legacy `.zdebug_*` section was decompressed at parse
                // and is named `.debug_*`, as the placement pass names it.
                let raw_name = obj.section_name(shdr);
                let index = section.section().index();
                let mbind = !naming.lld && shdr.sh_flags & bald_layout_mbind::FLAG != 0;
                let identity = if mbind {
                    anyhow::ensure!(
                        shdr.sh_flags & SHF_ALLOC != 0 && shdr.sh_info <= 4096,
                        "invalid GNU MBIND merge section"
                    );
                    (shdr.sh_info + 1) | ((shdr.sh_flags as u32 & 0x405) << 16)
                } else {
                    0
                };
                let oname = if naming.relocatable {
                    raw_name
                } else if mbind {
                    bald_layout_mbind::output_name(shdr.sh_flags, shdr.sh_type)
                } else {
                    match decompressed_debug_suffix(obj, index, raw_name) {
                        Some(suffix) => output_name(storage.retain([b".debug_", suffix].concat())),
                        None if matches!(raw_name.get(1), Some(b's' | b'g')) => {
                            bald_layout_bin_names::scripted_orphan_name(obj, raw_name, shdr, naming)
                        }
                        None => output_name(raw_name),
                    }
                };
                let align = obj.section_geometry(index).1;
                let local = match stats.iter().position(|n| n.meta.mbind == identity && same_name(n.name, oname)) {
                    Some(i) => i,
                    None => {
                        stats.push(NameStats {
                            name: oname,
                            meta: MergeMetadata { flags: shdr.sh_flags, kind: shdr.sh_type, mbind: identity },
                            align: 1,
                            frags: 0,
                            bytes: 0,
                            alloc: false,
                        });
                        stats.len() - 1
                    }
                };
                let name = &mut stats[local];
                name.meta.flags |= shdr.sh_flags;
                name.align = name.align.max(align);
                name.alloc |= shdr.sh_flags & SHF_ALLOC != 0;
                if representatives[si].index() == si {
                    name.frags += scanned[si].0.len();
                    name.bytes += shdr.sh_size;
                }
                aligns[k] = align;
                data[k] = obj.section_bytes(section.section().index())?;
                locals[k] = local as u32;
            }
            Ok(stats)
        })
        .collect::<Result<_>>()?;
    let mut names: Vec<&'link [u8]> = Vec::new();
    let mut name_meta: Vec<MergeMetadata> = Vec::new();
    let mut name_align: Vec<u64> = Vec::new();
    let mut representative_frags_by_name: Vec<usize> = Vec::new();
    let mut name_alloc: Vec<bool> = Vec::new();
    let mut representative_bytes = 0u64;
    let remap: Vec<Vec<MergeNameId>> = chunk_names
        .iter()
        .map(|stats| {
            stats
                .iter()
                .map(|stat| {
                    let ni = match names
                        .iter()
                        .enumerate()
                        .position(|(i, n)| name_meta[i].mbind == stat.meta.mbind && same_name(n, stat.name))
                    {
                        Some(i) => i,
                        None => {
                            names.push(stat.name);
                            name_meta.push(stat.meta);
                            name_align.push(1);
                            representative_frags_by_name.push(0);
                            name_alloc.push(false);
                            names.len() - 1
                        }
                    };
                    name_align[ni] = name_align[ni].max(stat.align);
                    name_meta[ni].flags |= stat.meta.flags;
                    representative_frags_by_name[ni] += stat.frags;
                    name_alloc[ni] |= stat.alloc;
                    representative_bytes += stat.bytes;
                    MergeNameId::from_usize_unchecked(ni)
                })
                .collect()
        })
        .collect();
    let sec_ni: Vec<MergeNameId> =
        sec_local.par_iter().enumerate().map(|(si, &local)| remap[si / NAME_CHUNK][local as usize]).collect();
    // The fragment tables don't depend on interning order, so allocate them
    // in parallel; content shards fill them below.
    let mut frag_table_of = Vec::with_capacity(nsec);
    let mut frag_table_sections = Vec::new();
    for (si, &representative) in representatives.iter().enumerate() {
        let table = if representative.index() == si {
            let table = FragTableId(frag_table_sections.len() as u32);
            frag_table_sections.push(MergeInputId::from_usize_unchecked(si));
            table
        } else {
            frag_table_of[representative.index()]
        };
        frag_table_of.push(table);
    }
    let nnames = names.len();
    let representative_frags: usize = representative_frags_by_name.iter().sum();
    // Debug-heavy links are usually about 20-30% distinct fragments, but long
    // Rust names can be mostly unique, and starting those tables at 30%
    // forces hashbrown to re-read the name bytes while growing. Average
    // fragment length separates the shapes (unique-heavy > 110 B;
    // duplicate-heavy < 80 B), so reserve 75% only beyond 96 bytes.
    let many_merge_frags = representative_frags >= 65_536;
    let unique_heavy = many_merge_frags && representative_bytes >= representative_frags as u64 * 96;
    // At this scale the hash-identified table beats exact comparison. With
    // every scan's second hash recorded it never reads fragment bytes, so
    // mostly-unique populations gain too (TensorFlow debug resolve -35%);
    // without it, each fragment is rehashed from its bytes, which only pays
    // when duplicates dominate.
    #[cfg(any(target_arch = "x86_64", all(target_os = "linux", target_arch = "aarch64", target_endian = "little")))]
    let long_compare =
        bald_performance_policy::merge::PRODUCTION.long_compare(representative_frags, unique_heavy && !hashed2);
    #[cfg(not(any(
        target_arch = "x86_64",
        all(target_os = "linux", target_arch = "aarch64", target_endian = "little")
    )))]
    let long_compare = false;
    // ARM admits the byte-free probe path only: retain exact comparison
    // when the scan would require hashing every fragment again here.
    #[cfg(all(target_os = "linux", target_arch = "aarch64", target_endian = "little"))]
    let long_compare = long_compare && hashed2 && SHARDS == LARGE_MERGE_SHARDS;
    let compact_merge_radix =
        long_compare && bald_performance_policy::merge::PRODUCTION.compact_radix(representative_frags);
    let estimate_tables =
        long_compare && bald_performance_policy::merge::PRODUCTION.estimate_cardinality(representative_frags);
    let initial_table_capacity: Vec<usize> = representative_frags_by_name
        .iter()
        .map(|&n| {
            if unique_heavy {
                n.saturating_mul(3) / (4 * SHARDS)
            } else if !long_compare && many_merge_frags && representative_bytes >= representative_frags as u64 * 80 {
                // Medium-length debug strings can exceed the 30% estimate;
                // reserve half to avoid re-reading their bytes on growth.
                n / (2 * SHARDS)
            } else {
                n.saturating_mul(3) / (10 * SHARDS)
            }
        })
        .collect();
    // Giant links record each representative fragment's result in scan order
    // (see `DedupResults`): one slot per fragment, a table's slots starting
    // at `result_start`. Smaller links write their tables directly.
    let mut result_start = vec![0usize];
    if long_compare {
        for &si in &frag_table_sections {
            result_start.push(result_start.last().unwrap() + scanned[si.index()].0.len());
        }
    }
    let mut results = UninitVec::<u32>::new(*result_start.last().unwrap());
    let result_writer = results.writer();
    let mut direct_tables: Vec<&'link mut [std::mem::MaybeUninit<MergeFrag>]> = if long_compare {
        Vec::new()
    } else {
        frag_table_sections
            .par_iter()
            .map(|&si| {
                // The shard writers below scatter by content hash. Prefault
                // the destination sequentially without filling values that
                // every fragment write will replace.
                storage.with_arena(|arena| arena.slice_sparse_prefault::<MergeFrag>(scanned[si.index()].0.len()))
            })
            .collect()
    };
    // Each shard writes only its own fragments' slots, disjoint by
    // construction.
    let table_writers: Vec<SharedInit<'_, MergeFrag>> =
        direct_tables.iter_mut().map(|slots| SharedInit::new(slots)).collect();
    let shards: Vec<ShardDedup<'link>> = (0..SHARDS)
        .into_par_iter()
        .map(|sh| {
            // Deduplication is independent per canonical output name. Keeping
            // that partition as separate dictionaries removes both the name
            // and the full routing hash from every random-read entry.
            let mut tables: Vec<HashTable<DedupEntry>> = initial_table_capacity
                .iter()
                .map(|&n| HashTable::with_capacity(if long_compare { 0 } else { n }))
                .collect();
            let mut long_tables: Vec<_> = if let Some(scan_estimates) =
                scan_estimates.as_ref().filter(|_| estimate_tables && SHARDS == LARGE_MERGE_SHARDS)
            {
                names
                    .iter()
                    .map(|name| {
                        let estimate = scan_estimates
                            .iter()
                            .find(|(known, _)| same_name(known, name))
                            .map_or(0, |(_, shards)| shards[sh].capacity());
                        LongTable::with_capacity(estimate)
                    })
                    .collect()
            } else if estimate_tables {
                // Estimate distinct content within each output name and shard.
                // Repeated fragments should not inflate the reservation; a
                // low estimate is safe because the exact table can grow.
                let mut estimates = vec![Cardinality::default(); nnames];
                for &section in &frag_table_sections {
                    let si = section.index();
                    let (scan, offsets) = scanned[si];
                    let sketch = &mut estimates[sec_ni[si].index()];
                    for fragment in &scan[offsets[sh] as usize..offsets[sh + 1] as usize] {
                        sketch.insert(fragment.h);
                    }
                }
                estimates.iter().map(|e| LongTable::with_capacity(e.capacity())).collect()
            } else if long_compare {
                initial_table_capacity.iter().map(|&n| LongTable::with_capacity(n)).collect()
            } else {
                Vec::new()
            };
            let mut local = vec![0u64; nnames];
            let mut aligns = vec![1u64; nnames];
            let mut writes = many_merge_frags
                .then(|| initial_table_capacity.iter().map(|&n| Vec::with_capacity(n)).collect::<Vec<_>>());
            // Tables are created in first-representative order. Aliases have
            // no fragments to deduplicate; do not revisit them in every shard.
            for (table_id, &section) in frag_table_sections.iter().enumerate() {
                let si = section.index();
                let (scan, offsets) = scanned[si];
                let own = &scan[offsets[sh] as usize..offsets[sh + 1] as usize];
                if own.is_empty() {
                    continue;
                }
                let ni = sec_ni[si];
                let align = sec_align[si];
                aligns[ni.index()] = aligns[ni.index()].max(align);
                let data = merge_data[si];
                let local = &mut local[ni.index()];
                let output = writes.as_mut().map(|w| &mut w[ni.index()]);
                if long_compare {
                    let results = (result_writer, result_start[table_id] + offsets[sh] as usize);
                    let table = &mut long_tables[ni.index()];
                    match (align == 1, hashed2) {
                        (true, true) => {
                            dedup_fragment_slice_long::<false, true>(own, data, table, results, align, local, output)
                        }
                        (true, false) => {
                            dedup_fragment_slice_long::<false, false>(own, data, table, results, align, local, output)
                        }
                        (false, true) => {
                            dedup_fragment_slice_long::<true, true>(own, data, table, results, align, local, output)
                        }
                        (false, false) => {
                            dedup_fragment_slice_long::<true, false>(own, data, table, results, align, local, output)
                        }
                    }
                } else {
                    let fragments = (table_writers[table_id], sh as u8);
                    let table = &mut tables[ni.index()];
                    if align == 1 {
                        dedup_fragment_slice::<false>(own, data, table, fragments, align, local, output);
                    } else {
                        dedup_fragment_slice::<true>(own, data, table, fragments, align, local, output);
                    }
                }
            }
            ShardDedup { sizes: local, aligns, writes }
        })
        .collect();
    drop(table_writers);
    if !long_compare {
        let frag_tables: Vec<&'link mut [MergeFrag]> = direct_tables
            .into_iter()
            .map(|table| {
                // SAFETY: each representative scan contains every fragment
                // index exactly once, the shard ranges partition that scan,
                // and the completed parallel collect above is a write barrier.
                unsafe { assume_init_mut(table) }
            })
            .collect();
        let deferred = vec![false; frag_tables.len()];
        return Ok(PreDedupN {
            scanned,
            orders,
            names,
            name_meta,
            name_align,
            sec_ni,
            representatives,
            frag_tables,
            frag_table_of,
            frag_table_sections,
            results: Vec::new(),
            result_start,
            deferred,
            shards,
            many_merge_frags,
            compact_merge_radix,
        });
    }
    for shard in &shards {
        if shard.sizes.iter().any(|&size| size > u64::from(DEDUP_OWNED)) {
            anyhow::bail!("a merged section shard is larger than 2 GiB");
        }
    }
    // SAFETY: the shard ranges partition every representative scan, each
    // shard filled its own ranges, and the completed parallel collect above
    // is a write barrier.
    let results = unsafe { results.assume_init() };
    // Section GC reads the tables of allocated names. The others (debug
    // strings above all) are expanded only once their shard bases are known,
    // so that one pass both orders and rebases them.
    let deferred: Vec<bool> = frag_table_sections.iter().map(|&si| !name_alloc[sec_ni[si.index()].index()]).collect();
    let frag_tables: Vec<&'link mut [MergeFrag]> = frag_table_sections
        .par_iter()
        .enumerate()
        .map(|(table, &si)| {
            if deferred[table] {
                return Default::default();
            }
            let results = &results[result_start[table]..result_start[table + 1]];
            expand_results::<SHARDS, OFFSETS>(storage, scanned[si.index()], results, [0; SHARDS])
        })
        .collect();
    Ok(PreDedupN {
        scanned,
        orders,
        names,
        name_meta,
        name_align,
        sec_ni,
        representatives,
        frag_tables,
        frag_table_of,
        frag_table_sections,
        results,
        result_start,
        deferred,
        shards,
        many_merge_frags,
        compact_merge_radix,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bald_layout_bin_merge_core::{FragScan, FragmentId};

    #[test]
    fn ordered_expansion_matches_shard_order_expansion() {
        const SHARDS: usize = LARGE_MERGE_SHARDS;
        const OFFSETS: usize = LARGE_MERGE_OFFSETS;
        let storage = LinkStorage::new();
        // Lengths include ones past the order entry's escape value.
        let lens: Vec<u32> = (0..500u32).map(|i| if i % 37 == 0 { 3000 + i } else { 1 + i % 90 }).collect();
        let shard = |fi: usize| (fi * 7 + fi / 3) % SHARDS;
        let mut offsets = [0u32; OFFSETS];
        for fi in 0..lens.len() {
            offsets[shard(fi) + 1] += 1;
        }
        for sh in 0..SHARDS {
            offsets[sh + 1] += offsets[sh];
        }
        let mut scan =
            vec![FragScan { h: 0, h2: 0, fi: FragmentId::from_usize_unchecked(0), in_off: 0, len: 0 }; lens.len()];
        let mut order = Vec::with_capacity(lens.len());
        let mut cursor = offsets;
        let mut in_off = 0;
        for (fi, &len) in lens.iter().enumerate() {
            let sh = shard(fi);
            let fi_id = FragmentId::from_usize_unchecked(fi);
            scan[cursor[sh] as usize] = FragScan { h: 0, h2: 0, fi: fi_id, in_off, len };
            cursor[sh] += 1;
            order.push((len.min(u32::from(ORDER_LONG)) as u16) << ORDER_SHARD_BITS | sh as u16);
            in_off += len;
        }
        let results: Vec<u32> =
            (0..lens.len() as u32).map(|pos| (pos * 11) | if pos % 3 == 0 { DEDUP_OWNED } else { 0 }).collect();
        let bases: [u32; SHARDS] = std::array::from_fn(|sh| sh as u32 * 100_000);
        let sec = (&scan[..], &offsets);
        let want = expand_results::<SHARDS, OFFSETS>(&storage, sec, &results, bases);
        let (got, _) = expand_ordered::<SHARDS, OFFSETS>(&storage, sec, &order, &results, bases, true);
        assert_eq!(want.len(), got.len());
        for (w, g) in want.iter().zip(got.iter()) {
            assert_eq!((w.in_off, w.out_off, w.len, w.owned, w.shard), (g.in_off, g.out_off, g.len, g.owned, g.shard));
        }
        let first = first_result::<SHARDS, OFFSETS>(sec, &results, bases).unwrap();
        assert_eq!((first.in_off, first.out_off), (want[0].in_off, want[0].out_off));
    }
}
