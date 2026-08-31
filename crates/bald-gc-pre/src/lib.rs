//! --gc-sections: mark-sweep liveness over input sections.
//!
//! Runs after symbol resolution (edges follow the resolved symbol tables)
//! and before layout (dead sections join the COMDAT discard masks, so
//! downstream phases — including dead-FDE elimination in the .eh_frame
//! rebuild — need no extra logic).

use anyhow::{Context, Result};
use rayon::prelude::*;

use bald_elf::{SHF_ALLOC, SHF_MERGE, STT_SECTION};
use bald_elf_abi::Shdr;
use bald_input_cache_format::GcPreParts;
use bald_input_cache_state::CacheRecorder;
use bald_input_cache_store::{gcpre, record_gcpre};
use bald_input_storage::{LinkArena, LinkStorage, par_collect_ok};
use bald_input_types::{FileId, FileRef, InputSectionId, ObjectFile, SectionId, SymbolId};

pub const SHF_GNU_RETAIN: u64 = 1 << 21;

/// Sections that are always roots (or must never be collected).
pub fn is_pinned(name: &[u8], shdr: &Shdr) -> bool {
    if shdr.sh_flags & SHF_GNU_RETAIN != 0 {
        return true;
    }
    // Nearly every name fails this check (function-sections links ask it
    // for hundreds of thousands of .text.* / .rodata.* / .debug_* names),
    // so dispatch on the second byte: the common names fall out after one
    // or two byte compares instead of nine prefix scans.
    let one = |p: &[u8]| name == p || (name.starts_with(p) && name.get(p.len()) == Some(&b'.'));
    if name.first() != Some(&b'.') {
        return false;
    }
    match name.get(1) {
        Some(b'i') => one(b".init") || one(b".init_array"),
        Some(b'f') => one(b".fini") || one(b".fini_array"),
        Some(b'p') => one(b".preinit_array"),
        Some(b'c') => one(b".ctors"),
        Some(b'd') => one(b".dtors"),
        Some(b'n') => one(b".note"),
        Some(b't') => one(b".tm_clone_table"),
        _ => false,
    }
}

/// Reconstruct the sweep bitmap for a cached GC precompute. Cache misses build
/// the same bitmap in their existing section walk, so only cache hits pay this
/// pass (and avoid serially repeating it after resolution).
fn collectable_sections<'link>(
    arena: &mut LinkArena<'_, 'link>,
    obj: &ObjectFile<'link>,
) -> &'link [u64] {
    // SAFETY: one u64 covers 64 entries of the already-valid section slice.
    let out = unsafe { arena.slice_zeroed_trusted_len::<u64>(obj.sections.len().div_ceil(64)) };
    for (si, shdr) in obj.sections.iter().enumerate() {
        if shdr.sh_flags & (SHF_ALLOC | SHF_MERGE) != SHF_ALLOC {
            continue;
        }
        let name = obj.section_name(shdr);
        if name != b".eh_frame" && !name.starts_with(b".eh_frame.") {
            out[si / 64] |= 1u64 << (si % 64);
        }
    }
    out
}

/// Sections a script's `KEEP(...)` names: roots, whatever references them.
/// A script that keeps nothing pays one branch for the whole link.
pub fn script_keep_roots(
    files: &[FileRef],
    sc: &bald_script_sections::Sections,
) -> Vec<InputSectionId> {
    if !sc.has_keep() {
        return Vec::new();
    }
    files
        .par_iter()
        .enumerate()
        .flat_map_iter(|(fi, obj)| {
            obj.sections
                .iter()
                .enumerate()
                .filter_map(move |(si, shdr)| {
                    if shdr.sh_flags & SHF_ALLOC == 0 {
                        return None;
                    }
                    matches!(
                        sc.place(obj.name, obj.section_name(shdr), shdr.sh_flags),
                        Some(bald_script_sections::Place::Into { keep: true, .. })
                    )
                    .then_some(InputSectionId::from_usize_unchecked(fi, si))
                })
        })
        .collect()
}

/// Resolution-independent gc precomputation, built CONCURRENTLY with
/// symbol resolution on gc-sections links. The mark fixpoint's edge
/// STRUCTURE — which sections reference which symbols — is fixed at parse;
/// only the final symbol -> defining-section mapping needs resolution. So
/// the expensive parts (walking every relocation into deduplicated
/// per-section edge lists, parsing .eh_frame FDE structure, scanning every
/// section name for pinned roots) all run inside resolve's window, and the
/// gc phase itself shrinks to a table build plus a compact-edge drain.
///
/// [`GcEdge`] keeps the compact one-word graph representation behind typed
/// constructors and accessors. Per-section lists are deduplicated through a
/// small direct-mapped filter; surviving repeats only cost the drain an
/// idempotent no-op mark.
pub struct GcPre<'link> {
    /// Per file: flat edge words + per-section offsets (len sections+1).
    pub per_file: Vec<GcFileEdges<'link>>,
    /// Per file: bitmap over symbol indices of globals any edge references.
    /// The target table resolves ONLY these — computing the three-load
    /// resolution chain for every symbol cost more chain-walks than the
    /// edges themselves consume.
    pub referenced: Vec<&'link [u64]>,
    /// Per file: per-64-symbol prefix counts of `referenced` bits (plus the
    /// total), mapping a symbol index to its DENSE target-table slot.
    /// Global edge words carry the dense index already (rewritten at
    /// precompute); this is for the FDE skeleton's raw symbol indices.
    pub rank: Vec<&'link [u32]>,
    /// Per file: .eh_frame FDE structure — (func sym, lsda sym list).
    /// Keeping the file index in the outer vector lets the extraction
    /// pipeline move each member's prepared descriptors into place without
    /// copying and rewriting every FDE after live-file indices are known.
    pub fdes: Vec<Vec<(SymbolId, &'link [SymbolId])>>,
    /// (file, start, end) ranges into `fdes`, small enough that one oversized
    /// codegen object cannot become an indivisible Rayon tail.
    pub fde_groups: Vec<FdeGroup>,
    /// Pinned root sections (name-matched; start/stop roots need
    /// resolution and are handled at gc time — they are rare).
    pub pinned: Vec<InputSectionId>,
    /// Per file, a compact bitmap of sections the sweep is allowed to drop.
    /// Built while precompute already has section flags/names hot.
    pub collectable: Vec<&'link [u64]>,
    /// Per file, local SHF_MERGE relocation roots extracted from the edge
    /// table while precompute is already off the critical path.
    pub merge_refs: Vec<Vec<MergeRef>>,
}

/// Per-loaded-file GC analyses completed while archive members are parsed.
/// Failed speculative analyses record `None`; the ordinary final pass repeats
/// them and preserves the original error timing. `get_or_init` makes a
/// duplicate request explicitly idempotent instead of computing twice and
/// silently discarding one completed analysis.
pub struct GcPipeline<'link> {
    slots: Vec<std::sync::OnceLock<Option<GcPre<'link>>>>,
}

impl<'link> GcPipeline<'link> {
    pub fn new(n: usize) -> Self {
        Self {
            slots: (0..n).map(|_| std::sync::OnceLock::new()).collect(),
        }
    }

    pub fn fill(
        &self,
        storage: &'link LinkStorage,
        cache_session: CacheRecorder<'link>,
        idx: usize,
        obj: &'link ObjectFile<'link>,
    ) {
        self.slots[idx].get_or_init(|| {
            precompute_impl(storage, cache_session, std::slice::from_ref(&obj)).ok()
        });
    }
}

/// One edge in GC's compact relocation graph.
///
/// The representation remains exactly one `u64`: global edges set the high
/// bit and carry a symbol/dense-target index; local edges carry either a
/// section ID or `(section ID, merge-fragment offset)`. Callers cannot mix
/// those fields or accidentally interpret the overflow marker as a symbol.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, bytemuck::Pod, bytemuck::Zeroable)]
pub struct GcEdge(u64);

/// A validated per-file compressed graph. Construction proves that offsets
/// cover every input section, are monotone, end at the edge-table length, and
/// that every local edge names a section in this file. Consumers can carry
/// this capability instead of repeatedly coupling two unrelated slices.
#[derive(Clone, Copy)]
pub struct GcFileEdges<'link> {
    edges: &'link [GcEdge],
    offsets: &'link [u32],
}

impl<'link> GcFileEdges<'link> {
    fn validated(
        edges: &'link [GcEdge],
        offsets: &'link [u32],
        section_count: usize,
    ) -> Option<Self> {
        if offsets.len() != section_count + 1
            || offsets.first().copied()? != 0
            || offsets.last().copied()? as usize != edges.len()
            || offsets.windows(2).any(|pair| pair[0] > pair[1])
            || edges.iter().any(|&edge| {
                matches!(edge.target(), GcEdgeTarget::Local(section) if section.index() >= section_count)
            })
        {
            return None;
        }
        Some(Self { edges, offsets })
    }

    fn built(edges: &'link [GcEdge], offsets: &'link [u32], section_count: usize) -> Self {
        debug_assert_eq!(offsets.len(), section_count + 1);
        debug_assert_eq!(offsets.first(), Some(&0));
        debug_assert_eq!(
            offsets.last().copied().map(|n| n as usize),
            Some(edges.len())
        );
        Self { edges, offsets }
    }

    #[inline]
    pub fn edges(self) -> &'link [GcEdge] {
        self.edges
    }

    #[inline]
    pub fn offsets(self) -> &'link [u32] {
        self.offsets
    }

    #[inline]
    pub fn section_count(self) -> usize {
        self.offsets.len() - 1
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GcEdgeTarget {
    Global(usize),
    Local(SectionId),
}

impl GcEdge {
    const GLOBAL_BIT: u64 = 1 << 63;

    #[inline]
    fn global_symbol(symbol: SymbolId) -> Self {
        Self(Self::GLOBAL_BIT | u64::from(symbol.get()))
    }

    #[inline]
    fn global_dense(index: u32) -> Self {
        Self(Self::GLOBAL_BIT | u64::from(index))
    }

    #[inline]
    fn global_index(self) -> Option<usize> {
        (self.0 & Self::GLOBAL_BIT != 0).then_some((self.0 & !Self::GLOBAL_BIT) as usize)
    }

    #[inline]
    pub fn target(self) -> GcEdgeTarget {
        match self.global_index() {
            Some(index) => GcEdgeTarget::Global(index),
            None => GcEdgeTarget::Local(self.local_section()),
        }
    }

    #[inline]
    fn local(section: SectionId) -> Self {
        debug_assert_eq!(section.get() & 0x8000_0000, 0);
        Self(u64::from(section.get()))
    }

    #[inline]
    fn merge(section: SectionId, offset: MergeOffset) -> Self {
        debug_assert_ne!(section.get(), 0);
        debug_assert_eq!(section.get() & 0x8000_0000, 0);
        Self((u64::from(section.get()) << 32) | u64::from(offset.get()))
    }

    #[inline]
    fn local_section(self) -> SectionId {
        debug_assert!(self.global_index().is_none());
        if self.0 > u64::from(u32::MAX) {
            SectionId::from_u32((self.0 >> 32) as u32)
        } else {
            SectionId::from_u32(self.0 as u32)
        }
    }

    #[inline]
    fn merge_parts(self) -> Option<(SectionId, MergeOffset)> {
        (self.global_index().is_none() && self.0 > u64::from(u32::MAX)).then(|| {
            (
                SectionId::from_u32((self.0 >> 32) as u32),
                MergeOffset(self.0 as u32),
            )
        })
    }

    #[inline]
    fn word(self) -> u64 {
        self.0
    }
}

const _: [(); 8] = [(); std::mem::size_of::<GcEdge>()];

/// Offset stored in a packed SHF_MERGE edge.
///
/// Fragment maps use `u32`; a larger but otherwise valid ELF offset is kept
/// as `OVERFLOW` so the final fragment lookup retains its existing diagnostic
/// instead of silently losing the root.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct MergeOffset(u32);

impl MergeOffset {
    const OVERFLOW: Self = Self(u32::MAX);

    #[inline]
    fn from_relocation(value: i128) -> Option<Self> {
        (0..=u64::MAX as i128)
            .contains(&value)
            .then(|| u32::try_from(value).map(Self).unwrap_or(Self::OVERFLOW))
    }

    #[inline]
    const fn get(self) -> u32 {
        self.0
    }
}

#[inline]
fn gc_edges(words: &[u64]) -> &[GcEdge] {
    bytemuck::cast_slice(words)
}

#[inline]
fn edge_words(edges: &[GcEdge]) -> &[u64] {
    bytemuck::cast_slice(edges)
}

#[derive(Clone, Copy)]
pub struct MergeRef {
    pub source: SectionId,
    pub target_section: SectionId,
    pub offset: u32,
}

/// One parallel slice of a file's decoded FDE descriptors. Its three compact
/// identity words retain the former `(u32, u32, u32)` representation while
/// preventing a file ID from being used as an FDE boundary.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FdeGroup {
    file: FileId,
    start: FdeId,
    end: FdeId,
}

impl FdeGroup {
    #[inline]
    fn new(file: FileId, start: usize, end: usize) -> Self {
        Self {
            file,
            start: FdeId::from_usize_unchecked(start),
            end: FdeId::from_usize_unchecked(end),
        }
    }

    #[inline]
    pub const fn file(self) -> FileId {
        self.file
    }

    #[inline]
    pub const fn start(self) -> usize {
        self.start.index()
    }

    #[inline]
    pub const fn end(self) -> usize {
        self.end.index()
    }

    #[inline]
    fn set_file(&mut self, file: FileId) {
        self.file = file;
    }
}

#[repr(transparent)]
#[derive(Clone, Copy)]
struct FdeId(u32);

impl FdeId {
    #[inline(always)]
    const fn from_usize_unchecked(index: usize) -> Self {
        debug_assert!(index <= u32::MAX as usize);
        Self(index as u32)
    }

    #[inline]
    const fn index(self) -> usize {
        self.0 as usize
    }
}

const _: [(); 12] = [(); std::mem::size_of::<FdeGroup>()];

#[inline]
fn symbol_ids(words: &[u32]) -> &[SymbolId] {
    // SAFETY: `SymbolId` is `repr(transparent)` over u32, with identical
    // size/alignment, and this immutable view cannot manufacture new values.
    unsafe { std::slice::from_raw_parts(words.as_ptr().cast(), words.len()) }
}

fn extract_merge_refs(edges: &[GcEdge], offsets: &[u32]) -> Vec<MergeRef> {
    let mut refs = Vec::new();
    for source in 0..offsets.len().saturating_sub(1) {
        let lo = offsets[source] as usize;
        let hi = offsets[source + 1] as usize;
        for &edge in &edges[lo..hi] {
            if let Some((target_section, offset)) = edge.merge_parts() {
                refs.push(MergeRef {
                    source: SectionId::from_usize_unchecked(source),
                    target_section,
                    offset: offset.get(),
                });
            }
        }
    }
    refs
}

/// Cursor-only writer for a preallocated edge table. The allocation is sized
/// from the parser's relocation count, and callers can only append: the one
/// initialized-prefix proof therefore lives here instead of at every emit
/// site.
struct EdgeWriter<'a> {
    edges: &'a mut [GcEdge],
    initialized: usize,
}

impl<'a> EdgeWriter<'a> {
    fn new(edges: &'a mut [GcEdge]) -> Self {
        Self {
            edges,
            initialized: 0,
        }
    }

    #[inline]
    fn len(&self) -> usize {
        self.initialized
    }

    #[inline]
    fn push(&mut self, edge: GcEdge) {
        debug_assert!(self.initialized < self.edges.len());
        // SAFETY: the parser's `alloc_rela_count` reserves one slot for every
        // relocation this pass can emit; this cursor advances exactly once
        // per emitted edge and never exposes the uninitialized suffix.
        unsafe { *self.edges.get_unchecked_mut(self.initialized) = edge };
        self.initialized += 1;
    }
}

/// Sequential writer for the section-offset table. It owns the section
/// cursor, so call sites cannot accidentally publish offsets out of order.
struct OffsetWriter<'a> {
    offsets: &'a mut [u32],
    next: usize,
}

impl<'a> OffsetWriter<'a> {
    fn new(offsets: &'a mut [u32], section_count: usize) -> Self {
        assert_eq!(offsets.len(), section_count + 1);
        Self { offsets, next: 0 }
    }

    #[inline]
    fn begin_section(&mut self, edge_count: usize) {
        debug_assert!(self.next + 1 < self.offsets.len());
        // SAFETY: `next` begins at zero, advances once per input section, and
        // construction reserves one additional sentinel entry.
        unsafe { *self.offsets.get_unchecked_mut(self.next) = edge_count as u32 };
        self.next += 1;
    }

    fn finish(self, edge_count: usize) {
        debug_assert_eq!(self.next + 1, self.offsets.len());
        // SAFETY: the sequential section walk consumed every non-sentinel
        // slot, leaving exactly `next` for the terminal edge count.
        unsafe { *self.offsets.get_unchecked_mut(self.next) = edge_count as u32 };
    }
}

/// Bitset whose logical bit capacity was checked once at construction.
struct PackedBitmapMut<'a> {
    words: &'a mut [u64],
    bit_count: usize,
}

impl<'a> PackedBitmapMut<'a> {
    fn new(words: &'a mut [u64], bit_count: usize) -> Self {
        assert_eq!(words.len(), bit_count.div_ceil(64));
        Self { words, bit_count }
    }

    #[inline]
    fn mark(&mut self, bit: usize) {
        debug_assert!(bit < self.bit_count);
        // SAFETY: every bit comes from a validated section/symbol index and
        // construction checked that the packed allocation covers them all.
        let word = unsafe { self.words.get_unchecked_mut(bit / 64) };
        *word |= 1u64 << (bit % 64);
    }
}

/// Per-section direct-mapped edge deduplicator. The stamp is the capability
/// proving that a `MaybeUninit` key was written for the current section.
struct EdgeFilter {
    keys: [std::mem::MaybeUninit<GcEdge>; 32],
    stamps: [usize; 32],
}

/// Coupled referenced-bit and prefix-rank slices. Their relative lengths are
/// fixed when rank construction completes (and validated by cache decoding),
/// so the per-symbol hot path can load both words without rechecking them.
#[derive(Clone, Copy)]
struct DenseRanks<'a> {
    referenced: &'a [u64],
    rank: &'a [u32],
}

impl<'a> DenseRanks<'a> {
    #[inline]
    fn new(referenced: &'a [u64], rank: &'a [u32]) -> Self {
        debug_assert_eq!(rank.len(), referenced.len() + 1);
        Self { referenced, rank }
    }

    #[inline]
    fn word(self, symbol: usize) -> (u32, u64) {
        let word = symbol / 64;
        debug_assert!(word < self.referenced.len());
        // SAFETY: the coupled slices cover the same symbol table and every
        // caller validates `symbol` against that table before constructing an
        // edge or asking for an FDE target.
        unsafe {
            (
                *self.rank.get_unchecked(word),
                *self.referenced.get_unchecked(word),
            )
        }
    }

    #[inline]
    fn index(self, symbol: usize) -> u32 {
        let (base, bits) = self.word(symbol);
        base + (bits & ((1u64 << (symbol % 64)) - 1)).count_ones()
    }
}

impl EdgeFilter {
    fn new() -> Self {
        Self {
            keys: [std::mem::MaybeUninit::uninit(); 32],
            stamps: [usize::MAX; 32],
        }
    }

    #[inline]
    fn insert(&mut self, section: usize, edge: GcEdge) -> bool {
        let slot = (edge.word().wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 59) as usize;
        if self.stamps[slot] == section {
            // SAFETY: a slot receives the current section stamp only after
            // its key is initialized below.
            if unsafe { *self.keys[slot].assume_init_ref() } == edge {
                return false;
            }
        }
        self.keys[slot].write(edge);
        self.stamps[slot] = section;
        true
    }
}

/// Build the per-word rank table and rewrite raw global-symbol edge indices
/// to their dense ranks. Generic x86-64 does not include POPCNT, so
/// `count_ones` expands to a software sequence; dispatch the whole loop once
/// per file and keep the feature test out of the per-edge path.
fn rank_and_renumber(referenced: &[u64], rank: &mut [u32], edges: &mut [GcEdge]) {
    #[cfg(target_arch = "x86_64")]
    if std::arch::is_x86_feature_detected!("popcnt") {
        // SAFETY: guarded by the runtime POPCNT feature test above.
        unsafe { rank_and_renumber_popcnt(referenced, rank, edges) };
        return;
    }

    let mut acc = 0u32;
    for (w, &bits) in referenced.iter().enumerate() {
        rank[w] = acc;
        acc += bits.count_ones();
    }
    rank[referenced.len()] = acc;
    for edge in edges {
        if let Some(symbol) = edge.global_index() {
            *edge = GcEdge::global_dense(dense_idx(referenced, rank, symbol));
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "popcnt")]
unsafe fn rank_and_renumber_popcnt(referenced: &[u64], rank: &mut [u32], edges: &mut [GcEdge]) {
    use std::arch::x86_64::_popcnt64;

    let mut acc = 0u32;
    for (w, &bits) in referenced.iter().enumerate() {
        rank[w] = acc;
        acc += _popcnt64(bits as i64) as u32;
    }
    rank[referenced.len()] = acc;
    let dense = DenseRanks::new(referenced, rank);
    for edge in edges {
        if let Some(s) = edge.global_index() {
            let (base, bits) = dense.word(s);
            let below = bits & ((1u64 << (s % 64)) - 1);
            *edge = GcEdge::global_dense(base + _popcnt64(below as i64) as u32);
        }
    }
}

pub fn precompute<'link>(
    storage: &'link LinkStorage,
    cache_session: CacheRecorder<'link>,
    files: &[FileRef<'link>],
) -> Result<GcPre<'link>> {
    precompute_impl(storage, cache_session, files)
}

fn precompute_impl<'link>(
    storage: &'link LinkStorage,
    cache_session: CacheRecorder<'link>,
    files: &[FileRef<'link>],
) -> Result<GcPre<'link>> {
    // Everything here is a pure function of ONE input file (edges are
    // fi-free, FDEs are a flat u32 stream, pinned roots are section
    // indices), so a file that passed the warm-relink cache's validators
    // serves its whole precompute from the cache mmap; misses compute as
    // before and register their tables for the teardown rewrite.
    struct FilePre<'link> {
        edges: GcFileEdges<'link>,
        referenced: &'link [u64],
        rank: &'link [u32],
        /// Flat FDE stream: `[func_sym, n_lsda, lsda_sym * n]*`.
        fdes: &'link [u32],
        /// Pinned root SECTION indices (owning file implied).
        pinned: &'link [u32],
        /// Bitmap of sections eligible for the final dead-section sweep.
        collectable: &'link [u64],
        merge_refs: Vec<MergeRef>,
    }
    let decode =
        |arena: &mut LinkArena<'_, 'link>, obj: &ObjectFile<'link>| -> Option<FilePre<'link>> {
            let blob = gcpre(cache_session.read(), obj.name)?;
            let p = GcPreParts::decode(blob, obj.sections.len(), obj.symbols.len().div_ceil(64))?;
            // The cache file is input, not a soundness boundary. Validate the
            // indices later consumed through GC's invariant-backed hot paths.
            if p.pinned.iter().any(|&s| s as usize >= obj.sections.len()) {
                return None;
            }
            let edges = GcFileEdges::validated(gc_edges(p.edges), p.offsets, obj.sections.len())?;
            let merge_refs = extract_merge_refs(edges.edges(), edges.offsets());
            Some(FilePre {
                edges,
                referenced: p.referenced,
                rank: p.rank,
                fdes: p.fdes,
                pinned: p.pinned,
                collectable: collectable_sections(arena, obj),
                merge_refs,
            })
        };
    let per_file: Vec<FilePre<'link>> = par_collect_ok(files.par_iter().map(|obj| {
        storage.with_arena(|arena| -> Result<FilePre<'link>> {
            if let Some(fp) = decode(arena, obj) {
                record_gcpre(
                    cache_session,
                    obj.cache_record,
                    GcPreParts {
                        edges: edge_words(fp.edges.edges()),
                        offsets: fp.edges.offsets(),
                        referenced: fp.referenced,
                        rank: fp.rank,
                        pinned: fp.pinned,
                        fdes: fp.fdes,
                    },
                    true,
                );
                return Ok(fp);
            }
            let nsec = obj.sections.len();
            // SAFETY: these counts are bounded by the already-valid section
            // and symbol slices; the extra offset sentinel is much smaller
            // than one section header.
            let offsets = unsafe { arena.slice_zeroed_trusted_len::<u32>(nsec + 1) };
            let referenced =
                unsafe { arena.slice_zeroed_trusted_len::<u64>(obj.symbols.len().div_ceil(64)) };
            let total = obj.alloc_rela_count;
            // SAFETY: the parser derives this aggregate from disjoint Rela
            // slices in one already-valid input buffer; GcEdge is smaller.
            let edges = unsafe { arena.slice_zeroed_trusted_len::<GcEdge>(total) };
            let mut merge_refs: Vec<MergeRef> = Vec::new();
            let mut fdes: Vec<u32> = Vec::new();
            let mut pinned: Vec<u32> = Vec::new();
            // SAFETY: one u64 covers 64 entries of the section slice above.
            let collectable = unsafe { arena.slice_zeroed_trusted_len::<u64>(nsec.div_ceil(64)) };
            let n = {
                let mut offset_writer = OffsetWriter::new(offsets, nsec);
                let mut referenced_bits = PackedBitmapMut::new(referenced, obj.symbols.len());
                let mut edge_writer = EdgeWriter::new(edges);
                let mut collectable_bits = PackedBitmapMut::new(collectable, nsec);
                let mut filter = EdgeFilter::new();
                for (si, shdr) in obj.sections.iter().enumerate() {
                    offset_writer.begin_section(edge_writer.len());
                    // Only SHF_ALLOC sections participate in the mark: roots are
                    // alloc-gated, and the sweep only ever discards alloc
                    // sections. Test the flag before touching the section-name
                    // table; debug-heavy links otherwise rebuild a name slice for
                    // every non-alloc section merely to skip it below.
                    if shdr.sh_flags & SHF_ALLOC == 0 {
                        continue;
                    }
                    let name = obj.section_name(shdr);
                    if is_pinned(name, shdr) {
                        pinned.push(si as u32);
                    }
                    let is_eh_frame = name == b".eh_frame" || name.starts_with(b".eh_frame.");
                    if shdr.sh_flags & SHF_MERGE == 0 && !is_eh_frame {
                        collectable_bits.mark(si);
                    }
                    if is_eh_frame {
                        // FDE structure: no ordinary reachability edges (the
                        // fixpoint applies FDE edges conditionally), just the
                        // parsed skeleton. Local merge-root records below share
                        // this edge slice only so the persistent cache retains
                        // them; their container mark is harmless because merge
                        // sections are never swept as whole sections.
                        let data = obj.section_bytes(si)?;
                        let relas = obj.relas_for(si)?;
                        // Fragment GC used to revisit every unwind relocation
                        // after layout. Preserve its local merge roots while this
                        // already-required FDE parse has the stream hot. Like the
                        // old scan, this is deliberately conservative over every
                        // input FDE; dead-FDE filtering happens independently in
                        // the unwind rebuilder.
                        for rela in relas {
                            let sym_idx = bald_input_types::SymbolId::from_u32(rela.sym()).index();
                            if sym_idx >= obj.first_global {
                                continue;
                            }
                            let Some(sym) = obj.symbols.get(sym_idx) else {
                                continue;
                            };
                            let Some(target_section) =
                                obj.sym_real_shndx(sym_idx).map(SectionId::from_u32)
                            else {
                                continue;
                            };
                            if obj.sections[target_section.index()].sh_flags & SHF_MERGE == 0 {
                                continue;
                            }
                            let off = if sym.sym_type() == STT_SECTION {
                                sym.st_value as i128 + rela.r_addend as i128
                            } else {
                                sym.st_value as i128
                            };
                            let Some(offset) = MergeOffset::from_relocation(off) else {
                                continue;
                            };
                            let edge = GcEdge::merge(target_section, offset);
                            merge_refs.push(MergeRef {
                                source: SectionId::from_usize_unchecked(si),
                                target_section,
                                offset: offset.get(),
                            });
                            // Keep the metadata in the cached edge table too.
                            edge_writer.push(edge);
                        }
                        for entry in bald_eh_frame_read::records(data) {
                            let Ok(bald_eh_frame_read::Entry::Record(record)) = entry else {
                                break;
                            };
                            if record.format() != bald_eh_frame_read::Format::Dwarf32 {
                                break;
                            }
                            let pos = record.offset();
                            let end = record.end();
                            if record.is_cie() {
                                // A CIE. Its only relocation is the personality
                                // routine, reached through a `DW.ref.*` pointer in
                                // a section of its own that nothing else names, so
                                // without an edge here collection takes that
                                // section while the CIE pointing at it survives —
                                // and the first throw walks into a dead address.
                                // One section per link, needed whenever anything
                                // can throw, so the edge is unconditional, which
                                // is what GNU ld's collected output keeps too.
                                let lo = relas.partition_point(|r| (r.r_offset as usize) < pos);
                                let hi = relas.partition_point(|r| (r.r_offset as usize) < end);
                                for r in &relas[lo..hi] {
                                    let sym = r.sym() as usize;
                                    if sym >= obj.symbols.len() {
                                        continue;
                                    }
                                    // The personality pointer is a weak global
                                    // defined in the same object that names it, so
                                    // marking it referenced is not enough — that
                                    // records a use, not a root. Pin the section
                                    // holding it, and record the reference too so
                                    // a definition elsewhere is still kept.
                                    if sym >= obj.first_global {
                                        referenced_bits.mark(sym);
                                    }
                                    let target = obj.sym_shndx(sym);
                                    if target != 0 && (target as usize) < obj.sections.len() {
                                        pinned.push(target);
                                    }
                                }
                            }
                            if record.is_fde() {
                                let lo = relas.partition_point(|r| (r.r_offset as usize) < pos);
                                let hi = relas.partition_point(|r| (r.r_offset as usize) < end);
                                let frelas = &relas[lo..hi];
                                if let Some(first) = frelas.first() {
                                    fdes.push(first.sym());
                                    fdes.push((frelas.len() - 1) as u32);
                                    for r in &frelas[1..] {
                                        fdes.push(r.sym());
                                    }
                                    for r in frelas {
                                        let si = r.sym() as usize;
                                        if si < obj.symbols.len() && si >= obj.first_global {
                                            referenced_bits.mark(si);
                                        }
                                    }
                                }
                            }
                        }
                        continue;
                    }
                    // Debug-section relocs (.debug_info -> functions) can never
                    // fire as edges — a non-alloc section is never a root and no
                    // alloc section's code references one — so a -g link skipped
                    // the bulk of its relocations before the name lookup above.
                    let relas = obj.relas_for(si)?;
                    if relas.is_empty() {
                        continue;
                    }
                    // Direct-mapped dedup filter, logically reset per section by
                    // a section-index stamp. A target referenced by two sections
                    // must appear in BOTH lists — either section may be the one
                    // that turns live. Stamps avoid clearing all 32 keys for a
                    // section carrying only a handful of relocations. One
                    // hash + stamp/key compare + stores per relocation replaces the old
                    // 16-entry window scan (up to 16 compares each), and it
                    // catches far-apart repeats the window missed; a collision
                    // only lets a duplicate through, which costs the drain an
                    // idempotent no-op mark.
                    for rela in relas {
                        let sym_idx = bald_input_types::SymbolId::from_u32(rela.sym()).index();
                        if obj.symbols.get(sym_idx).is_none() {
                            continue;
                        };
                        let edge = if sym_idx >= obj.first_global {
                            referenced_bits.mark(sym_idx);
                            GcEdge::global_symbol(SymbolId::from_usize_unchecked(sym_idx))
                        } else if let Some(x) = obj.sym_real_shndx(sym_idx).map(SectionId::from_u32)
                        {
                            // A local symbol's section is always in the OWNING
                            // file — the expander knows which file it is walking,
                            // so direct edges carry only the section index. That
                            // also makes the per-file edge tables independent of
                            // file order, which the warm-relink cache requires.
                            if obj.sections[x.index()].sh_flags & SHF_MERGE != 0 {
                                // Fragment GC needs the offset as well as the
                                // container section. Preserve it in this edge
                                // while the relocation and local symbol are hot;
                                // the ordinary mark still reads `x` from it.
                                let sym = &obj.symbols[sym_idx];
                                let off = if sym.sym_type() == STT_SECTION {
                                    sym.st_value as i128 + rela.r_addend as i128
                                } else {
                                    sym.st_value as i128
                                };
                                if let Some(offset) = MergeOffset::from_relocation(off) {
                                    GcEdge::merge(x, offset)
                                } else {
                                    // Match the final fragment scan: an S+A that
                                    // is not even an unsigned input offset is not
                                    // a fragment root. The direct container edge
                                    // preserves ordinary GC's old behavior.
                                    GcEdge::local(x)
                                }
                            } else {
                                GcEdge::local(x)
                            }
                        } else {
                            continue;
                        };
                        if !filter.insert(si, edge) {
                            continue;
                        }
                        if let Some((target_section, offset)) = edge.merge_parts() {
                            merge_refs.push(MergeRef {
                                source: SectionId::from_usize_unchecked(si),
                                target_section,
                                offset: offset.get(),
                            });
                        }
                        edge_writer.push(edge);
                    }
                }
                let n = edge_writer.len();
                offset_writer.finish(n);
                n
            };
            // Renumber global edges to DENSE per-file indices (the rank of
            // the symbol's bit in `referenced`): the target table then packs
            // one slot per referenced global — a couple of MB, cache-resident
            // in the drain — instead of one per symbol (16MB of sparse,
            // fault-heavy slots on a mold-scale link).
            // SAFETY: the output is at most half the byte length of the
            // already-valid referenced slice, plus one u32 sentinel.
            let rank = unsafe { arena.slice_zeroed_trusted_len::<u32>(referenced.len() + 1) };
            rank_and_renumber(referenced, rank, &mut edges[..n]);
            let fdes_flat: &'link [u32] = {
                // SAFETY: the element count and type come directly from this
                // valid Vec<u32> allocation.
                let m = unsafe { arena.slice_zeroed_trusted_len::<u32>(fdes.len()) };
                m.copy_from_slice(&fdes);
                m
            };
            let pinned_flat: &'link [u32] = {
                // SAFETY: the element count and type come directly from this
                // valid Vec<u32> allocation.
                let m = unsafe { arena.slice_zeroed_trusted_len::<u32>(pinned.len()) };
                m.copy_from_slice(&pinned);
                m
            };
            let file_edges = GcFileEdges::built(&edges[..n], offsets, nsec);
            let fp = FilePre {
                edges: file_edges,
                referenced: &*referenced,
                rank: &*rank,
                fdes: fdes_flat,
                pinned: pinned_flat,
                collectable,
                merge_refs,
            };
            record_gcpre(
                cache_session,
                obj.cache_record,
                GcPreParts {
                    edges: edge_words(fp.edges.edges()),
                    offsets: fp.edges.offsets(),
                    referenced: fp.referenced,
                    rank: fp.rank,
                    pinned: fp.pinned,
                    fdes: fp.fdes,
                },
                false,
            );
            Ok(fp)
        })
    }))?;
    let mut pre = GcPre {
        per_file: Vec::with_capacity(files.len()),
        referenced: Vec::with_capacity(files.len()),
        rank: Vec::with_capacity(files.len()),
        fdes: Vec::with_capacity(files.len()),
        fde_groups: Vec::new(),
        pinned: Vec::new(),
        collectable: Vec::with_capacity(files.len()),
        merge_refs: Vec::with_capacity(files.len()),
    };
    for (fi, fp) in per_file.into_iter().enumerate() {
        pre.per_file.push(fp.edges);
        pre.referenced.push(fp.referenced);
        pre.rank.push(fp.rank);
        // Expand the flat FDE stream. The outer vector carries the file.
        let mut file_fdes = Vec::new();
        let mut i = 0usize;
        while i + 2 <= fp.fdes.len() {
            let func = SymbolId::from_u32(fp.fdes[i]);
            let nl = fp.fdes[i + 1] as usize;
            if i + 2 + nl > fp.fdes.len() {
                break; // defensive: malformed stream reads as truncated
            }
            file_fdes.push((func, symbol_ids(&fp.fdes[i + 2..i + 2 + nl])));
            i += 2 + nl;
        }
        const FDE_GROUP: usize = 4096;
        let nfde = file_fdes.len();
        validate_fde_capacity(nfde)
            .with_context(|| format!("{}: FDE count exceeds u32", files[fi].name))?;
        pre.fdes.push(file_fdes);
        for start in (0..nfde).step_by(FDE_GROUP) {
            pre.fde_groups.push(FdeGroup::new(
                FileId::from_usize_unchecked(fi),
                start,
                (start + FDE_GROUP).min(nfde),
            ));
        }
        pre.pinned.extend(fp.pinned.iter().map(|&si| {
            InputSectionId::new(FileId::from_usize_unchecked(fi), SectionId::from_u32(si))
        }));
        pre.collectable.push(fp.collectable);
        pre.merge_refs.push(fp.merge_refs);
    }
    Ok(pre)
}

#[inline]
fn validate_fde_capacity(count: usize) -> Result<()> {
    u32::try_from(count).context("FDE count exceeds u32")?;
    Ok(())
}

#[cfg(test)]
mod capacity_tests {
    use super::validate_fde_capacity;

    #[test]
    fn fde_limit_is_fallible() {
        assert!(validate_fde_capacity(1_000).is_ok());
        assert!(validate_fde_capacity(u32::MAX as usize).is_ok());
        assert!(validate_fde_capacity(u32::MAX as usize + 1).is_err());
    }
}

/// Assemble the live-file GC precompute from per-loaded-file pipeline slots.
/// A slot owns only link-lifetime slices plus small descriptor vectors, so moving a
/// completed piece never copies relocation or edge storage.
pub fn precompute_pipelined<'link>(
    storage: &'link LinkStorage,
    cache_session: CacheRecorder<'link>,
    files: &[FileRef<'link>],
    file_indices: &[usize],
    pipeline: GcPipeline<'link>,
) -> Result<GcPre<'link>> {
    debug_assert_eq!(files.len(), file_indices.len());
    let mut slots: Vec<Option<GcPre<'link>>> = pipeline
        .slots
        .into_iter()
        .map(std::sync::OnceLock::into_inner)
        .map(Option::flatten)
        .collect();
    let mut pieces = Vec::with_capacity(files.len());
    for (&obj, &loaded_idx) in files.iter().zip(file_indices) {
        pieces.push(match slots[loaded_idx].take() {
            Some(pre) => pre,
            // Members below the parse-pipeline byte threshold, and any
            // speculative analysis that hit malformed data, retain the
            // ordinary final-pass behavior.
            None => precompute(storage, cache_session, std::slice::from_ref(&obj))?,
        });
    }
    let pinned_count: usize = pieces.iter().map(|pre| pre.pinned.len()).sum();
    let fde_group_count: usize = pieces.iter().map(|pre| pre.fde_groups.len()).sum();
    let mut out = GcPre {
        per_file: Vec::with_capacity(files.len()),
        referenced: Vec::with_capacity(files.len()),
        rank: Vec::with_capacity(files.len()),
        fdes: Vec::with_capacity(files.len()),
        fde_groups: Vec::with_capacity(fde_group_count),
        pinned: Vec::with_capacity(pinned_count),
        collectable: Vec::with_capacity(files.len()),
        merge_refs: Vec::with_capacity(files.len()),
    };
    for (fi, mut pre) in pieces.into_iter().enumerate() {
        debug_assert_eq!(pre.per_file.len(), 1);
        out.per_file.extend(pre.per_file);
        out.referenced.extend(pre.referenced);
        out.rank.extend(pre.rank);
        out.fdes.append(&mut pre.fdes);
        for group in &mut pre.fde_groups {
            group.set_file(FileId::from_usize_unchecked(fi));
        }
        out.fde_groups.append(&mut pre.fde_groups);
        for root in &mut pre.pinned {
            *root = InputSectionId::new(FileId::from_usize_unchecked(fi), root.section());
        }
        out.pinned.append(&mut pre.pinned);
        out.collectable.extend(pre.collectable);
        out.merge_refs.extend(pre.merge_refs);
    }
    Ok(out)
}

/// Rank of symbol `sym`'s bit within the `referenced` bitmap — its dense
/// index in the per-file target table. `rank` holds the per-word prefix
/// counts (one entry per 64 symbols, plus the total).
#[inline]
pub fn dense_idx(referenced: &[u64], rank: &[u32], sym: usize) -> u32 {
    DenseRanks::new(referenced, rank).index(sym)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gc_edge_variants_round_trip_without_growing() {
        let global = GcEdge::global_symbol(SymbolId::from_u32(17));
        assert_eq!(global.target(), GcEdgeTarget::Global(17));

        let local = GcEdge::local(SectionId::from_u32(23));
        assert_eq!(local.target(), GcEdgeTarget::Local(SectionId::from_u32(23)));
        assert_eq!(local.merge_parts(), None);

        let merge = GcEdge::merge(SectionId::from_u32(29), MergeOffset(31));
        assert_eq!(merge.target(), GcEdgeTarget::Local(SectionId::from_u32(29)));
        assert_eq!(
            merge.merge_parts(),
            Some((SectionId::from_u32(29), MergeOffset(31)))
        );
        assert_eq!(edge_words(&[merge]), &[merge.word()]);
    }

    #[test]
    fn file_edge_capability_rejects_inconsistent_tables() {
        let edges = [GcEdge::local(SectionId::from_u32(1))];
        let valid = GcFileEdges::validated(&edges, &[0, 1, 1], 2).unwrap();
        assert_eq!(valid.section_count(), 2);
        assert!(GcFileEdges::validated(&edges, &[0, 1], 2).is_none());
        assert!(GcFileEdges::validated(&edges, &[0, 1, 0], 2).is_none());

        let bad_edge = [GcEdge::local(SectionId::from_u32(2))];
        assert!(GcFileEdges::validated(&bad_edge, &[0, 1, 1], 2).is_none());
    }

    #[test]
    fn packed_table_writers_own_their_cursors() {
        let mut edges = [GcEdge(0); 2];
        let mut offsets = [0; 3];
        let mut edge_writer = EdgeWriter::new(&mut edges);
        let mut offset_writer = OffsetWriter::new(&mut offsets, 2);
        offset_writer.begin_section(edge_writer.len());
        edge_writer.push(GcEdge::local(SectionId::from_u32(1)));
        offset_writer.begin_section(edge_writer.len());
        edge_writer.push(GcEdge::local(SectionId::from_u32(0)));
        offset_writer.finish(edge_writer.len());
        assert_eq!(offsets, [0, 1, 2]);
    }

    #[test]
    fn oversized_merge_offset_has_an_explicit_marker() {
        assert_eq!(
            MergeOffset::from_relocation(i128::from(u32::MAX) + 1),
            Some(MergeOffset::OVERFLOW)
        );
        assert_eq!(MergeOffset::from_relocation(-1), None);
    }
}
