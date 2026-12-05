//! --gc-sections: mark-sweep liveness after resolution, before layout.
//! Edges follow resolved symbols; dead sections share COMDAT discard masks
//! with downstream phases, including .eh_frame dead-FDE elimination.

use anyhow::{Context, Result};
use bald_error::implementation::integer_context as int_context;
use rayon::prelude::*;

use bald_cache_gc_codec::GcPreParts;
use bald_elf_types::SHF_ALLOC;
use bald_gc_edges::{GcEdge, GcFileEdges, edge_words, gc_edges};
use bald_gc_section_scan::{Chunk, Sink, scan_section};
use bald_input_cache_state::CacheRecorder;
use bald_input_cache_store::{gcpre, record_gcpre};
use bald_input_storage::{LinkArena, LinkStorage, par_collect_ok};
use bald_input_types::{FileId, FileRef, InputSectionId, ObjectFile, SectionId, SymbolId};

/// Reconstruct the sweep bitmap for a cached GC precompute. Cache misses build
/// the same bitmap in their existing section walk, so only cache hits pay this
/// pass (and avoid serially repeating it after resolution).
fn collectable_sections<'link>(arena: &mut LinkArena<'_, 'link>, obj: &ObjectFile<'link>) -> &'link [u64] {
    // SAFETY: one u64 covers 64 entries of the already-valid section slice.
    let out = unsafe { arena.slice_zeroed_trusted_len::<u64>(obj.sections.len().div_ceil(64)) };
    for (si, shdr) in obj.sections.iter().enumerate() {
        if shdr.sh_flags & SHF_ALLOC == 0 {
            continue;
        }
        let name = obj.section_name(shdr);
        // As the uncached walk: neither unwind table is ever swept.
        if name != b".eh_frame" && !name.starts_with(b".eh_frame.") && name != b".sframe" {
            out[si / 64] |= 1u64 << (si % 64);
        }
    }
    group_companions(obj, out);
    out
}

fn group_companions(obj: &ObjectFile<'_>, collectable: &mut [u64]) {
    for group in obj.comdat_groups {
        if group.members.iter().any(|m| obj.sec_class[m.index()].alloc()) {
            for member in group.members {
                if !obj.sec_class[member.index()].alloc() {
                    collectable[member.index() / 64] |= 1u64 << (member.index() % 64);
                }
            }
        }
    }
}

/// Explicit KEEP roots; GNU ordinary metadata also roots allocated targets.
pub fn script_keep_roots(files: &[FileRef], sc: &bald_script_sections::Sections) -> Vec<InputSectionId> {
    use bald_script_sections::{Command, Place};
    if !sc.has_keep() {
        return Vec::new();
    }
    let keeps: Vec<_> = (sc.commands().iter().enumerate())
        .filter(|(_, c)| matches!(c, Command::Output(_)))
        .flat_map(|(_, c)| c.input_specs().filter(|spec| spec.keep))
        .collect();
    let keeps_section = |obj: &FileRef, shdr: &bald_elf_abi::Shdr| {
        let (file, name) = (obj.origin.source(obj.name), obj.section_name(shdr));
        match sc.place(file, name, shdr.sh_flags) {
            Some(Place::Into { keep, .. }) => keep || keeps.iter().any(|s| s.matches(file, name, shdr.sh_flags)),
            None => keeps.iter().any(|s| s.matches(file, name, shdr.sh_flags)),
            Some(Place::Discard) => false,
        }
    };
    files
        .par_iter()
        .enumerate()
        .flat_map_iter(|(fi, obj)| {
            obj.sections.iter().enumerate().filter_map(move |(si, shdr)| {
                ((shdr.sh_flags & SHF_ALLOC != 0
                    || !sc.lld
                        && obj.name_flags.gc_metadata()
                        && obj.sec_class[si].named()
                        && obj.name_flags.gc_metadata_section(obj.section_name(shdr), shdr.sh_type))
                    && !(sc.lld && shdr.sh_flags & bald_elf_types::SHF_LINK_ORDER != 0)
                    && keeps_section(obj, shdr))
                .then_some(InputSectionId::from_usize_unchecked(fi, si))
            })
        })
        .collect()
}

/// Resolution-independent gc precomputation, built CONCURRENTLY with
/// symbol resolution on gc-sections links. The mark fixpoint's edge
/// STRUCTURE — which sections reference which symbols — is fixed at parse;
/// only the final symbol -> defining-section mapping needs resolution.
///
/// Per-section edge lists are deduplicated through a small direct-mapped
/// filter; surviving repeats only cost the drain an idempotent no-op mark.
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
    /// Per file: .eh_frame FDE structure, the flat precompute stream
    /// `[func_sym, n_deps, dependency_sym * n]*` read by [`FdeRecords`].
    /// Keeping the file index in the outer vector lets the extraction
    /// pipeline move each member's prepared descriptors into place without
    /// copying and rewriting every FDE after live-file indices are known.
    pub fdes: Vec<&'link [u32]>,
    /// (file, start, end) word ranges of whole records in `fdes`, small
    /// enough that one oversized codegen object cannot become an
    /// indivisible Rayon tail.
    pub fde_groups: Vec<FdeGroup>,
    /// Pinned root sections (name-matched; start/stop roots need
    /// resolution and are handled at gc time — they are rare).
    pub pinned: Vec<InputSectionId>,
    /// Direct CIE personality references, resolved after symbol selection.
    pub personalities: Vec<(FileId, SymbolId)>,
    /// Per file, a compact bitmap of sections the sweep is allowed to drop.
    /// Built while precompute already has section flags/names hot.
    pub collectable: Vec<&'link [u64]>,
}

/// Per-loaded-file GC analyses completed while archive members are parsed.
/// Failed speculative analyses record `None`; the ordinary final pass repeats
/// them and preserves the original error timing.
pub struct GcPipeline<'link> {
    slots: Vec<std::sync::OnceLock<Option<GcPre<'link>>>>,
}

impl<'link> GcPipeline<'link> {
    pub fn new(n: usize) -> Self {
        Self { slots: (0..n).map(|_| std::sync::OnceLock::new()).collect() }
    }

    pub fn fill(
        &self,
        storage: &'link LinkStorage,
        cache_session: CacheRecorder<'link>,
        idx: usize,
        obj: &'link ObjectFile<'link>,
    ) {
        self.slots[idx].get_or_init(|| precompute(storage, cache_session, std::slice::from_ref(&obj)).ok());
    }
}

/// One parallel slice of a file's FDE stream: three compact words, typed so
/// a file ID cannot be used as a stream offset.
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
        Self { file, start: FdeId::from_usize_unchecked(start), end: FdeId::from_usize_unchecked(end) }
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

/// `(function symbol, LSDA and personality dependencies)` per FDE of a flat
/// stream. A truncated record ends the stream, as malformed cache data must.
#[derive(Clone)]
pub struct FdeRecords<'a> {
    words: &'a [u32],
}

impl<'a> FdeRecords<'a> {
    pub fn new(words: &'a [u32]) -> Self {
        Self { words }
    }
}

impl<'a> Iterator for FdeRecords<'a> {
    type Item = (SymbolId, &'a [SymbolId]);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let [func, n, rest @ ..] = self.words else {
            self.words = &[];
            return None;
        };
        let Some((deps, tail)) = rest.split_at_checked(*n as usize) else {
            self.words = &[];
            return None;
        };
        self.words = tail;
        Some((SymbolId::from_u32(*func), symbol_ids(deps)))
    }
}

impl<'link> GcPre<'link> {
    /// The FDEs of one parallel group.
    #[inline]
    pub fn group_fdes(&self, group: FdeGroup) -> FdeRecords<'link> {
        FdeRecords::new(&self.fdes[group.file().index()][group.start()..group.end()])
    }
}

#[inline]
fn symbol_ids(words: &[u32]) -> &[SymbolId] {
    // SAFETY: `SymbolId` is `repr(transparent)` over u32, with identical
    // size/alignment, and this immutable view cannot manufacture new values.
    unsafe { std::slice::from_raw_parts(words.as_ptr().cast(), words.len()) }
}

/// Cursor-only writer for an edge table sized from the parser's relocation
/// count.
struct EdgeWriter<'a> {
    edges: &'a mut [GcEdge],
    initialized: usize,
}

impl<'a> EdgeWriter<'a> {
    fn new(edges: &'a mut [GcEdge]) -> Self {
        Self { edges, initialized: 0 }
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
        unsafe { (*self.rank.get_unchecked(word), *self.referenced.get_unchecked(word)) }
    }

    #[inline]
    fn index(self, symbol: usize) -> u32 {
        let (base, bits) = self.word(symbol);
        // Shift away this bit and all higher bits; both shift counts stay below 64.
        base + ((bits << (63 - (symbol % 64))) << 1).count_ones()
    }
}

/// Build the per-word rank table and rewrite raw global-symbol edge indices
/// to their dense ranks. Generic x86-64 does not include POPCNT, so
/// `count_ones` expands to a software sequence; dispatch the whole loop once
/// per file and keep the feature test out of the per-edge path.
fn rank_and_renumber(referenced: &[u64], rank: &mut [u32], edges: &mut [GcEdge]) {
    #[cfg(target_arch = "x86_64")]
    if bald_x86_features::has_popcnt() {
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
            // Two shifts handle bit zero without a mask or a shift by 64.
            let below = (bits << (63 - (s % 64))) << 1;
            *edge = GcEdge::global_dense(base + _popcnt64(below as i64) as u32);
        }
    }
}

/// The ordinary single-pass sink: the file's final tables.
struct Writers<'w, 'a> {
    edges: &'w mut EdgeWriter<'a>,
    referenced: &'w mut PackedBitmapMut<'a>,
    collectable: &'w mut PackedBitmapMut<'a>,
    pinned: &'w mut Vec<u32>,
    fdes: &'w mut Vec<u32>,
    personalities: &'w mut Vec<u32>,
}
impl Sink for Writers<'_, '_> {
    #[inline(always)]
    fn edge(&mut self, edge: GcEdge) {
        self.edges.push(edge);
    }
    #[inline(always)]
    fn referenced(&mut self, symbol: usize) {
        self.referenced.mark(symbol);
    }
    #[inline(always)]
    fn collectable(&mut self, section: usize) {
        self.collectable.mark(section);
    }
    fn pin(&mut self, section: u32) {
        self.pinned.push(section);
    }
    fn fde(&mut self, word: u32) {
        self.fdes.push(word);
    }
    fn fdes(&mut self, words: &[u32]) {
        self.fdes.extend_from_slice(words);
    }
    fn personality(&mut self, symbol: u32) {
        self.personalities.push(symbol);
    }
}
fn arena_copy<'link>(arena: &mut LinkArena<'_, 'link>, values: &[u32]) -> &'link [u32] {
    // SAFETY: the element count and type come directly from a valid slice.
    let copy = unsafe { arena.slice_zeroed_trusted_len::<u32>(values.len()) };
    copy.copy_from_slice(values);
    copy
}

pub fn precompute<'link>(
    storage: &'link LinkStorage,
    cache_session: CacheRecorder<'link>,
    files: &[FileRef<'link>],
) -> Result<GcPre<'link>> {
    // Everything here is a pure function of ONE input file (edges are
    // fi-free, FDEs are a flat u32 stream, pinned roots are section
    // indices), so a file that passed the warm-relink cache's validators
    // serves its whole precompute from the cache mmap; misses compute it and
    // register their tables for the teardown rewrite.
    struct FilePre<'link> {
        edges: GcFileEdges<'link>,
        referenced: &'link [u64],
        rank: &'link [u32],
        /// Flat FDE stream: `[func_sym, n_deps, dependency_sym * n]*`.
        fdes: &'link [u32],
        personalities: &'link [u32],
        /// Pinned root SECTION indices (owning file implied).
        pinned: &'link [u32],
        /// Bitmap of sections eligible for the final dead-section sweep.
        collectable: &'link [u64],
    }
    let decode = |arena: &mut LinkArena<'_, 'link>, obj: &ObjectFile<'link>| -> Option<FilePre<'link>> {
        let blob = gcpre(cache_session.read(), obj.name)?;
        let p = GcPreParts::decode(blob, obj.sections.len(), obj.symbols.len().div_ceil(64))?;
        // The cache file is input, not a soundness boundary. Validate the
        // indices later consumed through GC's invariant-backed hot paths.
        if p.pinned.iter().any(|&s| s as usize >= obj.sections.len())
            || p.personalities.iter().any(|&s| {
                let i = s as usize;
                i >= obj.symbols.len() || i >= obj.first_global && p.referenced[i / 64] & (1 << (i % 64)) == 0
            })
        {
            return None;
        }
        let edges = GcFileEdges::validated(gc_edges(p.edges), p.offsets, obj.sections.len())?;
        Some(FilePre {
            edges,
            referenced: p.referenced,
            rank: p.rank,
            fdes: p.fdes,
            personalities: p.personalities,
            pinned: p.pinned,
            collectable: collectable_sections(arena, obj),
        })
    };
    let record = |obj: &ObjectFile<'link>, fp: &FilePre<'link>, hit: bool| {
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
                personalities: fp.personalities,
            },
            hit,
        );
    };
    let per_file: Vec<FilePre<'link>> = par_collect_ok(files.par_iter().map(|obj| {
        storage.with_arena(|arena| -> Result<FilePre<'link>> {
            if let Some(fp) = decode(arena, obj) {
                // A cached precompute walks no relocations: prove the
                // tables the parse left to this pass.
                bald_input_relocations::check_all_deferred(obj.name, obj.symbols.len(), obj.sections, obj.relas)?;
                record(obj, &fp, true);
                return Ok(fp);
            }
            let nsec = obj.sections.len();
            anyhow::ensure!(
                nsec < bald_gc_edges::EDGE_INDEX_LIMIT && obj.symbols.len() < bald_gc_edges::EDGE_INDEX_LIMIT,
                "{}: too many sections or symbols for --gc-sections",
                obj.name
            );
            // SAFETY: these counts are bounded by the already-valid section
            // and symbol slices; the extra offset sentinel is much smaller
            // than one section header.
            let offsets = unsafe { arena.slice_zeroed_trusted_len::<u32>(nsec + 1) };
            let referenced = unsafe { arena.slice_zeroed_trusted_len::<u64>(obj.symbols.len().div_ceil(64)) };
            let total = obj.alloc_rela_count;
            // SAFETY: the parser derives this aggregate from disjoint Rela
            // slices in one already-valid input buffer; GcEdge is smaller.
            let edges = unsafe { arena.slice_zeroed_trusted_len::<GcEdge>(total) };
            let mut fdes: Vec<u32> = Vec::new();
            let mut personalities: Vec<u32> = Vec::new();
            let mut pinned: Vec<u32> = Vec::new();
            // SAFETY: one u64 covers 64 entries of the section slice above.
            let collectable = unsafe { arena.slice_zeroed_trusted_len::<u64>(nsec.div_ceil(64)) };
            let n = {
                let mut offset_writer = OffsetWriter::new(offsets, nsec);
                let mut referenced_bits = PackedBitmapMut::new(referenced, obj.symbols.len());
                let mut edge_writer = EdgeWriter::new(edges);
                let mut collectable_bits = PackedBitmapMut::new(collectable, nsec);
                // One huge object (a Rust fat-LTO crate) is one file here:
                // scan its sections in parallel chunks, then replay the
                // chunks in section order into the file's tables.
                if nsec >= 4096 && total >= 1 << 17 && rayon::current_num_threads() > 1 {
                    let per = nsec.div_ceil(rayon::current_num_threads() * 4).max(256);
                    let chunks: Vec<Chunk> = (0..nsec.div_ceil(per))
                        .into_par_iter()
                        .map(|chunk| {
                            let mut sink = Chunk::default();
                            for si in chunk * per..((chunk + 1) * per).min(nsec) {
                                sink.starts.push(sink.edges.len() as u32);
                                scan_section(obj, si, &mut sink)?;
                            }
                            Ok(sink)
                        })
                        .collect::<Vec<Result<Chunk>>>()
                        .into_iter()
                        // The first failing section in order, as a serial scan reports.
                        .collect::<Result<_>>()?;
                    for chunk in chunks {
                        let base = edge_writer.len();
                        for &start in &chunk.starts {
                            offset_writer.begin_section(base + start as usize);
                        }
                        for &edge in &chunk.edges {
                            edge_writer.push(edge);
                        }
                        for &symbol in &chunk.referenced {
                            referenced_bits.mark(symbol as usize);
                        }
                        for &section in &chunk.collectable {
                            collectable_bits.mark(section as usize);
                        }
                        pinned.extend_from_slice(&chunk.pinned);
                        fdes.extend_from_slice(&chunk.fdes);
                        personalities.extend_from_slice(&chunk.personalities);
                    }
                } else {
                    for si in 0..nsec {
                        offset_writer.begin_section(edge_writer.len());
                        scan_section(
                            obj,
                            si,
                            &mut Writers {
                                edges: &mut edge_writer,
                                referenced: &mut referenced_bits,
                                collectable: &mut collectable_bits,
                                pinned: &mut pinned,
                                fdes: &mut fdes,
                                personalities: &mut personalities,
                            },
                        )?;
                    }
                }
                let n = edge_writer.len();
                offset_writer.finish(n);
                n
            };
            group_companions(obj, collectable);
            // Renumber global edges to DENSE per-file indices (the rank of
            // the symbol's bit in `referenced`): the target table then packs
            // one slot per referenced global instead of one per symbol.
            // SAFETY: the output is at most half the byte length of the
            // already-valid referenced slice, plus one u32 sentinel.
            let rank = unsafe { arena.slice_zeroed_trusted_len::<u32>(referenced.len() + 1) };
            rank_and_renumber(referenced, rank, &mut edges[..n]);
            let fdes_flat = arena_copy(arena, &fdes);
            let pinned_flat = arena_copy(arena, &pinned);
            // SAFETY: the per-section scan above builds complete offsets and
            // resolves local targets against the input section table.
            let file_edges = unsafe { GcFileEdges::built(&edges[..n], offsets, nsec) };
            let fp = FilePre {
                edges: file_edges,
                referenced: &*referenced,
                rank: &*rank,
                fdes: fdes_flat,
                personalities: arena_copy(arena, &personalities),
                pinned: pinned_flat,
                collectable,
            };
            record(obj, &fp, false);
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
        personalities: Vec::new(),
        collectable: Vec::with_capacity(files.len()),
    };
    for (fi, fp) in per_file.into_iter().enumerate() {
        pre.per_file.push(fp.edges);
        pre.referenced.push(fp.referenced);
        pre.rank.push(fp.rank);
        // Group the flat FDE stream in place; the outer vector carries the file.
        const FDE_GROUP: usize = 4096;
        let words = fp.fdes;
        validate_fde_capacity(words.len()).with_context(|| format!("{}: FDE count exceeds u32", files[fi].name))?;
        let mut records = FdeRecords::new(words);
        let (mut start, mut count) = (0, 0);
        while records.next().is_some() {
            count += 1;
            if count == FDE_GROUP || records.words.is_empty() {
                let end = words.len() - records.words.len();
                pre.fde_groups.push(FdeGroup::new(FileId::from_usize_unchecked(fi), start, end));
                (start, count) = (end, 0);
            }
        }
        pre.fdes.push(words);
        pre.pinned.extend(
            fp.pinned.iter().map(|&si| InputSectionId::new(FileId::from_usize_unchecked(fi), SectionId::from_u32(si))),
        );
        pre.personalities
            .extend(fp.personalities.iter().map(|&sym| (FileId::from_usize_unchecked(fi), SymbolId::from_u32(sym))));
        pre.collectable.push(fp.collectable);
    }
    Ok(pre)
}

#[inline]
fn validate_fde_capacity(count: usize) -> Result<()> {
    u32::try_from(count).map_err(|e| int_context(e, "FDE count exceeds u32"))?;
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
    // Only selected input slots are needed. Taking directly avoids converting
    // the entire expanded population, including unselected archive members.
    let mut slots = pipeline.slots;
    let mut pieces = Vec::with_capacity(files.len());
    for (&obj, &loaded_idx) in files.iter().zip(file_indices) {
        pieces.push(match slots[loaded_idx].take().flatten() {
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
        personalities: Vec::new(),
        collectable: Vec::with_capacity(files.len()),
    };
    for (fi, mut pre) in pieces.into_iter().enumerate() {
        debug_assert_eq!(pre.per_file.len(), 1);
        out.per_file.extend(pre.per_file);
        out.referenced.extend(pre.referenced);
        out.rank.extend(pre.rank);
        for (file, _) in &mut pre.personalities {
            *file = FileId::from_usize_unchecked(fi);
        }
        out.personalities.append(&mut pre.personalities);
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
    use bald_gc_edges::MergeOffset;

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
        assert_eq!(MergeOffset::from_relocation(i128::from(u32::MAX) + 1), Some(MergeOffset::OVERFLOW));
        assert_eq!(MergeOffset::from_relocation(-1), None);
    }
    #[test]
    fn rank_renumber_matches_bit_by_bit_reference() {
        let referenced = [0, u64::MAX, 0x8123_4567_89ab_cdef, 1 << 63];
        let mut rank = [0; 5];
        let mut edges: Vec<_> = (0..256).map(GcEdge::global_dense).collect();
        edges.push(GcEdge::local(SectionId::from_u32(7)));
        rank_and_renumber(&referenced, &mut rank, &mut edges);
        for (s, edge) in edges[..256].iter().enumerate() {
            let expected = (0..s).filter(|&bit| referenced[bit / 64] >> (bit % 64) & 1 != 0).count();
            assert_eq!(edge.global_index(), Some(expected));
        }
        assert_eq!(rank[4], referenced.iter().map(|w| w.count_ones()).sum());
        assert_eq!(edges[256], GcEdge::local(SectionId::from_u32(7)));
    }
}
