//! Output-section and merge-fragment data structures.

use anyhow::Result;
use bald_elf::{PF_R, PF_W, PF_X, SHF_EXECINSTR, SHF_WRITE, SHT_NOBITS};
use bald_error::InternalErrorExt as _;
use bald_input_storage::LinkStorage;
use bald_input_types::{FileId, SectionId};
use bald_parallel_write::SeededOnce;

bald_id::define_u32_id! {
    /// Index of one finalized SHF_MERGE fragment map.
    pub struct MergeMapId;
}

/// Index of a real ELF output section.
///
/// This is deliberately distinct from input-section indices and from the
/// synthetic placement states used for dropped, merge, and `.eh_frame`
/// inputs. It has the same representation and indexing code as `u32`.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, bytemuck::Zeroable)]
pub struct OutputSectionId(u32);

impl OutputSectionId {
    #[inline]
    pub const fn from_u32(value: u32) -> Self {
        Self(value)
    }

    /// Construct after the layout entry point has bounded the maximum number
    /// of output sections for this link.
    #[inline(always)]
    pub const fn from_usize_unchecked(value: usize) -> Self {
        debug_assert!(value <= u32::MAX as usize);
        Self(value as u32)
    }

    #[inline]
    pub const fn get(self) -> u32 {
        self.0
    }

    #[inline]
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

const _: [(); std::mem::size_of::<u32>()] = [(); std::mem::size_of::<OutputSectionId>()];

/// An output section carrying SHF_LINK_ORDER and the output section it
/// describes. Both values are output-section identities, not ELF indices;
/// the output writer translates them only when it emits section headers.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkOrderTarget {
    pub section: OutputSectionId,
    pub target: OutputSectionId,
}

const _: [(); std::mem::size_of::<(u32, u32)>()] = [(); std::mem::size_of::<LinkOrderTarget>()];

/// A relocation root for one input fragment of an SHF_MERGE section.
///
/// Section GC discovers these while it is already streaming relocations.
/// The source pair is retained until binning so COMDAT/GC/ICF-discarded
/// relocation sites can be filtered against the final placements.
#[derive(Clone, Copy)]
pub struct MergeRoot {
    /// Owning file for both the relocation site and local target symbol.
    pub file: FileId,
    pub source_section: SectionId,
    pub target_section: SectionId,
    pub offset: u32,
}

const _: [(); 16] = [(); std::mem::size_of::<MergeRoot>()];

pub struct OutputSection {
    pub name: Box<[u8]>,
    pub flags: u64,
    pub sh_type: u32,
    pub align: u64,
    pub size: u64,
    /// Fixed record size for SHF_MERGE inputs. Only a relocatable output
    /// carries it forward: a final link has already done the merging, so it
    /// emits zero the way GNU ld does.
    pub entsize: u64,
    /// Assigned virtual address.
    pub addr: u64,
    /// Assigned LOAD address — where the image is loaded, as opposed to
    /// where it runs. The two differ only when a linker script gives the
    /// section an `AT` address: firmware runs `.data` from RAM but is
    /// flashed with it sitting after `.text` in ROM. Equal to `addr`
    /// everywhere else.
    pub lma: u64,
    /// Assigned file offset (for NOBITS: position where it would start).
    pub offset: u64,
    pub rank: u32,
}

impl OutputSection {
    pub fn is_nobits(&self) -> bool {
        self.sh_type == SHT_NOBITS
    }
    pub fn perm(&self) -> u32 {
        let mut p = PF_R;
        if self.flags & SHF_WRITE != 0 {
            p |= PF_W;
        }
        if self.flags & SHF_EXECINSTR != 0 {
            p |= PF_X;
        }
        p
    }
}

/// Where each fragment of one input SHF_MERGE section landed:
/// (input offset, output offset within outsec, length), sorted by input
/// offset.
/// One fragment of a mergeable input section: where it came from, where the
/// deduplicated copy lives, and whether this input is the one that first
/// defined it (the owner writes the output bytes; duplicates write nothing).
#[derive(Clone, Copy, bytemuck::Zeroable)]
pub struct MergeFrag {
    pub in_off: u32,
    pub out_off: u32,
    pub len: u32,
    pub owned: bool,
}

/// One already-deduplicated SHF_MERGE copy. Link storage retains the source
/// mapping, and distinct records own disjoint output ranges.
#[derive(Clone, Copy)]
pub struct MergeWrite<'link> {
    /// The first byte of an input-mapping range retained for `'link`.
    /// Keeping a thin reference plus the checked u32 length preserves the
    /// original 16-byte hot record while letting Rust derive Send/Sync.
    src: &'link u8,
    pub out_off: u32,
    pub len: u32,
}

const _: [(); 16] = [(); std::mem::size_of::<MergeWrite<'static>>()];

impl<'link> MergeWrite<'link> {
    pub fn new(src: &'link [u8], out_off: u32) -> Self {
        // The mergeability check proves the complete input section and its
        // fixed-size entries fit u32 before fragment scanning begins.
        debug_assert!(src.len() <= u32::MAX as usize);
        let len = src.len() as u32;
        let src = src.first().expect("merge fragment is empty");
        Self { src, out_off, len }
    }

    #[inline]
    pub fn bytes(&self) -> &[u8] {
        // SAFETY: `new` accepted the complete source slice and retained its
        // first-byte reference and exact length together.
        unsafe { std::slice::from_raw_parts(self.src, self.len as usize) }
    }

    /// Append a copy, coalescing only within the current input's write stream.
    /// `first_write` is the list length before collecting that input's copies.
    ///
    /// # Safety
    ///
    /// This copy and every record since `first_write` must belong to the same
    /// input mapping. Earlier records may come from unrelated allocations.
    #[inline]
    pub unsafe fn push_coalesced(self, writes: &mut Vec<Self>, first_write: usize) {
        debug_assert!(first_write <= writes.len());
        let coalesced = writes.len() > first_write
            && writes.last_mut().is_some_and(|last| {
                // SAFETY: the stream boundary excludes earlier mappings, and
                // the caller guarantees one mapping for this stream.
                unsafe { last.try_coalesce(self) }
            });
        if !coalesced {
            writes.push(self);
        }
    }

    /// Extend this copy across an immediately adjacent source and output run.
    /// SHF_MERGE bytes carry no relocations, so the combined memcpy is exactly
    /// equivalent to the two fragment copies it replaces.
    ///
    /// # Safety
    ///
    /// Both source ranges must belong to the same input mapping. Address
    /// adjacency alone cannot establish that allocation provenance.
    #[inline]
    pub unsafe fn try_coalesce(&mut self, next: Self) -> bool {
        let Some(out_end) = self.out_off.checked_add(self.len) else {
            return false;
        };
        let Some(combined) = self.len.checked_add(next.len) else {
            return false;
        };
        let Some(src_end) = (self.src as *const u8 as usize).checked_add(self.len as usize) else {
            return false;
        };
        if out_end != next.out_off || src_end != next.src as *const u8 as usize {
            return false;
        }
        self.len = combined;
        true
    }
}

pub struct MergeWriteGroup<'link> {
    pub outsec: OutputSectionId,
    writes: Vec<MergeWrite<'link>>,
    contiguous: bool,
}

impl<'link> MergeWriteGroup<'link> {
    /// The exact interval overwritten by a gap-free validated write stream.
    pub fn contiguous_range(&self) -> Option<(u32, u32)> {
        self.contiguous.then(|| {
            let (first, last) = self.first_and_last();
            (first.out_off, last.out_off + last.len)
        })
    }

    #[inline]
    pub fn writes(&self) -> &[MergeWrite<'link>] {
        &self.writes
    }

    #[inline]
    pub fn first_and_last(&self) -> (&MergeWrite<'link>, &MergeWrite<'link>) {
        debug_assert!(!self.writes.is_empty());
        // SAFETY: the only constructor rejects empty write lists, and the
        // list is immutable after construction.
        unsafe {
            (
                self.writes.get_unchecked(0),
                self.writes.get_unchecked(self.writes.len() - 1),
            )
        }
    }
}

/// Retained merge writes whose relative ranges are non-empty, ordered,
/// disjoint, and contained by their output sections. Keeping the groups
/// behind this capability lets the output hot path use unchecked disjoint
/// slices without re-walking every write after layout has finished.
pub struct MergeWritePlan<'link> {
    groups: Vec<MergeWriteGroup<'link>>,
}

impl<'link> MergeWritePlan<'link> {
    #[inline]
    pub fn groups(&self) -> &[MergeWriteGroup<'link>] {
        &self.groups
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.groups.is_empty()
    }
}

/// Builds a [`MergeWritePlan`] while merge-dedup is already visiting or
/// rebasing every retained write. `section_ends` also proves that separate
/// groups targeting the same output section do not overlap.
pub struct MergeWritePlanBuilder<'link> {
    groups: Vec<MergeWriteGroup<'link>>,
    section_ends: Vec<u32>,
    output_section_count: usize,
}

impl<'link> MergeWritePlanBuilder<'link> {
    pub fn new(output_section_count: usize) -> Self {
        Self {
            groups: Vec::new(),
            section_ends: Vec::new(),
            output_section_count,
        }
    }

    /// Rebase and validate one already-collected write stream in the same
    /// pass. This replaces the old rebase loop rather than adding a new scan.
    pub fn push_rebased(
        &mut self,
        outsec: OutputSectionId,
        mut writes: Vec<MergeWrite<'link>>,
        base: u32,
        section_size: u64,
    ) -> Result<()> {
        if writes.is_empty() {
            return Ok(());
        }
        if self.section_ends.is_empty() {
            self.section_ends.resize(self.output_section_count, 0);
        }
        let section_end = self
            .section_ends
            .get_mut(outsec.index())
            .internal_context("internal error: retained merge references missing output section")?;
        let mut previous_end = *section_end;
        let mut written = 0u64;
        for write in &mut writes {
            write.out_off = write
                .out_off
                .checked_add(base)
                .internal_context("internal error: retained merge write offset overflows")?;
            let end = write
                .out_off
                .checked_add(write.len)
                .internal_context("internal error: retained merge write range overflows")?;
            if write.out_off < previous_end || u64::from(end) > section_size {
                return Err(bald_error::internal(
                    "internal error: retained merge write ranges overlap or exceed their section",
                ));
            }
            written += u64::from(write.len);
            previous_end = end;
        }
        *section_end = previous_end;
        let contiguous = written == u64::from(previous_end - writes[0].out_off);
        self.groups.push(MergeWriteGroup {
            outsec,
            writes,
            contiguous,
        });
        Ok(())
    }

    /// Validate a stream whose offsets are already final. Used only for the
    /// GC-compacted streams rebuilt from fragment maps.
    pub fn push(
        &mut self,
        outsec: OutputSectionId,
        writes: Vec<MergeWrite<'link>>,
        section_size: u64,
    ) -> Result<()> {
        self.push_rebased(outsec, writes, 0, section_size)
    }

    pub fn finish(self) -> MergeWritePlan<'link> {
        MergeWritePlan {
            groups: self.groups,
        }
    }
}

/// Bucket granularity for `FragMap`'s lookup accelerator (64-byte windows).
///
/// Swept, so it does not have to be guessed again. Narrowing the window
/// shortens `map_offset_prepared`'s forward walk but multiplies the slots
/// `build_bucket` must fill, and those two move in opposite directions —
/// the scan is 1.63% of W10 and the build 1.81%, so neither dominates.
/// Matched plain builds, one worker, total link instructions:
///
/// ```text
///   shift          w5           w6           w8          w10
///     4      47,724,859  377,321,713  446,377,776  571,213,960
///     5      46,769,048  377,208,146  446,254,161  562,001,359
///     6      46,292,092  377,269,763  446,326,200  559,688,300
///     7      46,159,427  377,523,239  446,572,134  562,809,615
///     8      46,324,130  378,071,582  447,145,371  571,913,751
/// ```
///
/// The workloads disagree, which is why one global value cannot be optimal
/// everywhere: W10 has a clear minimum at 6 with both neighbours 0.4-0.6%
/// worse, W5 would prefer 7 by 0.29%, and W6/W8 nominally prefer 5 by 0.016%
/// — flat, because the mold self-link carries no debug-string flood to make
/// the fragment walk matter. Six is kept: it is the true optimum of the
/// largest and most merge-heavy link, and the only workload with a strong
/// preference. Do not re-fit this on a single workload (see rounds 120 and
/// 133); the curve above is the whole picture.
pub const FRAG_BUCKET_SHIFT: u32 = 6;

#[derive(Clone, Copy)]
pub struct PreparedOffsetMap<'link> {
    /// Wide `u32` slots or compact `u16` fine slots, retained as bytes so
    /// both representations keep one equally-sized inline slice descriptor.
    slots: &'link [u8],
    /// Zero for wide slots; otherwise the address of the retained compact u32
    /// block-base table. Keeping this as a sentinel pointer makes the hot
    /// descriptor 24 bytes rather than adding another fat slice.
    coarse: usize,
}

/// One-time radix storage without enlarging the relocation-hot `FragMap`.
///
/// Before initialization the slot carries the link owner needed by the cold
/// builder. `Once` gives its initializer exclusive access, which lets the
/// builder overwrite those same bytes with the prepared radix. Afterward hot
/// lookups read only the radix; the owner already retains all of its arrays.
struct LinkBucket<'link> {
    slot: SeededOnce<&'link LinkStorage, PreparedOffsetMap<'link>>,
}

impl<'link> LinkBucket<'link> {
    fn new(storage: &'link LinkStorage) -> Self {
        Self {
            slot: SeededOnce::new(storage),
        }
    }

    #[inline]
    fn get(&self) -> Option<PreparedOffsetMap<'link>> {
        self.slot.get()
    }

    #[inline]
    fn get_or_init(
        &self,
        build: impl FnOnce(&'link LinkStorage) -> PreparedOffsetMap<'link>,
    ) -> PreparedOffsetMap<'link> {
        self.slot.get_or_init(build)
    }
}

const _: [(); std::mem::size_of::<std::sync::OnceLock<PreparedOffsetMap<'static>>>()] =
    [(); std::mem::size_of::<LinkBucket<'static>>()];
const _: [(); std::mem::align_of::<std::sync::OnceLock<PreparedOffsetMap<'static>>>()] =
    [(); std::mem::align_of::<LinkBucket<'static>>()];

pub struct FragMap<'link> {
    pub outsec: OutputSectionId,
    /// Fragments in input order, arena-backed (one table per mergeable
    /// input section, alive for the rest of the link).
    frags: &'link [MergeFrag],
    /// False when this input is an exact whole-section duplicate sharing the
    /// first occurrence's fragment table. Offset mapping is identical, but
    /// only the representative may emit bytes.
    whole_owner: bool,
    compact_bucket: bool,
    /// Radix accelerator, built LAZILY on the first lookup. Ordinary maps
    /// store one u32 fragment index per bucket. Giant duplicate-heavy maps
    /// use a u16 index relative to one u32 base per 256 buckets, halving the
    /// large hot table without truncating the global fragment index.
    /// Logically, bucket `b` is the index of the last fragment whose `in_off`
    /// is at or below the bucket floor `b << SHIFT` (0 while no fragment
    /// starts that early).
    /// A lookup starts there and walks forward past at most the fragments
    /// inside one 64-byte window — debug-heavy links resolve hundreds of
    /// thousands of merge references, and the binary search this replaces
    /// paid ~17 mispredicting probes each where typical windows hold 2-3
    /// string fragments. Lazy because the other regime is just as real:
    /// links whose merge sections take few or no offset lookups (named
    /// merge symbols resolve through the precomputed value table) would
    /// pay the build for nothing — measured +7M instructions on the mold
    /// link when this was built eagerly.
    bucket: LinkBucket<'link>,
}

impl<'link> FragMap<'link> {
    pub fn new(
        storage: &'link LinkStorage,
        outsec: OutputSectionId,
        frags: &'link [MergeFrag],
        compact_bucket: bool,
    ) -> Self {
        assert!(!frags.is_empty(), "fragment maps require a fragment");
        FragMap {
            outsec,
            frags,
            whole_owner: true,
            compact_bucket,
            bucket: LinkBucket::new(storage),
        }
    }

    pub fn alias(
        storage: &'link LinkStorage,
        outsec: OutputSectionId,
        frags: &'link [MergeFrag],
        compact_bucket: bool,
    ) -> Self {
        assert!(!frags.is_empty(), "fragment maps require a fragment");
        FragMap {
            outsec,
            frags,
            whole_owner: false,
            compact_bucket,
            bucket: LinkBucket::new(storage),
        }
    }

    #[inline]
    pub fn owns_fragments(&self) -> bool {
        self.whole_owner
    }

    #[inline]
    pub fn fragments(&self) -> &'link [MergeFrag] {
        self.frags
    }

    /// Map an input-section offset to its absolute output address.
    #[inline]
    pub fn map_addr(&self, outsecs: &[OutputSection], in_off: u64) -> Result<u64> {
        Ok(outsecs[self.outsec.index()].addr + self.map_offset(in_off)?)
    }

    /// Map an input-section offset to its byte offset within the output
    /// section (i.e. `map_addr` without the section base). Callers that resolve
    /// many references into one merge section — the apply pass, once per
    /// relocation — look the base up once and add it, keeping this out of the
    /// hot path.
    #[inline]
    pub fn map_offset(&self, in_off: u64) -> Result<u64> {
        let bucket = self.prepare_offset_map();
        // SAFETY: the bucket was prepared by this map.
        unsafe { self.map_offset_prepared(bucket, in_off) }
    }

    /// Prepare the immutable radix used by repeated offset lookups. A caller
    /// that already caches this `FragMap` may retain the returned descriptor
    /// and avoid probing the `OnceLock` again for every lookup.
    #[inline]
    pub fn prepare_offset_map(&self) -> PreparedOffsetMap<'link> {
        match self.bucket.get() {
            Some(bucket) => bucket,
            None => self.build_bucket(),
        }
    }

    /// Map with the radix returned by this map's `prepare_offset_map`.
    ///
    /// # Safety
    ///
    /// `bucket` must be the non-empty radix returned by
    /// `self.prepare_offset_map()`.
    #[inline]
    pub unsafe fn map_offset_prepared(
        &self,
        bucket: PreparedOffsetMap<'link>,
        in_off: u64,
    ) -> Result<u64> {
        // The index is built once per merge section and read millions of
        // times. Both the build and the error path are outlined so this is
        // small enough to inline into the relocation applier — with the
        // builder's closure sitting in the middle it was not, and the call
        // cost more than the lookup.
        // Clamp offsets past the last bucket onto it: the forward walk
        // still lands on the last fragment at or below the target.
        let compact = bucket.coarse != 0;
        let bucket_len = if compact {
            bucket.slots.len() / size_of::<u16>()
        } else {
            bucket.slots.len() / size_of::<u32>()
        };
        let b = ((in_off >> FRAG_BUCKET_SHIFT) as usize).min(bucket_len.wrapping_sub(1));
        // Every FragMap comes from a validated non-empty SHF_MERGE section;
        // its prepared radix therefore has at least one bucket, and every
        // bucket entry is a fragment index written by `build_bucket`.
        debug_assert!(bucket_len != 0 && !self.frags.is_empty());
        // SAFETY: `b` is clamped to the non-empty slot table. A compact map
        // retains both allocations when it is built, and its coarse table has
        // one entry for every (possibly partial) group of 256 fine slots.
        let start = unsafe {
            if compact {
                let fine = bucket.slots.as_ptr().cast::<u16>();
                let coarse = bucket.coarse as *const u32;
                *coarse.add(b >> 8) + *fine.add(b) as u32
            } else {
                *bucket.slots.as_ptr().cast::<u32>().add(b)
            }
        };
        // Walked as a slice iterator, not an index: the indexed form reloads
        // the slice length and redoes the bounds check every step, which cost
        // more than the comparison it guards. The average walk is 3 steps and
        // this is the hottest line in the link.
        let start = start as usize;
        let mut i = start;
        // Safe suffix forms leave a panic landing pad in this very hot loop.
        // Use the same range once the radix invariant proves its start.
        // SAFETY: `start` came from the radix and therefore indexes `frags`,
        // so the suffix beginning one past it is in bounds (possibly empty).
        let rest = unsafe { self.frags.get_unchecked(start + 1..) };
        for f in rest {
            if (f.in_off as u64) > in_off {
                break;
            }
            i += 1;
        }
        // SAFETY: the radix supplied an in-range starting index and the loop
        // advances `i` only while visiting another element of `self.frags`.
        let f = unsafe { *self.frags.get_unchecked(i) };
        // A target BEFORE the first fragment wraps the subtraction and
        // fails the length test, same as the old i == 0 rejection.
        let delta = in_off.wrapping_sub(f.in_off as u64);
        if delta < f.len as u64 {
            return Ok(f.out_off as u64 + delta);
        }
        Err(no_frag(in_off))
    }

    #[cold]
    #[inline(never)]
    fn build_bucket(&self) -> PreparedOffsetMap<'link> {
        self.bucket.get_or_init(|storage| {
            let Some(last) = self.frags.last() else {
                return PreparedOffsetMap {
                    slots: &[],
                    coarse: 0,
                };
            };
            let nb = (last.in_off as usize >> FRAG_BUCKET_SHIFT) + 1;
            if self.compact_bucket {
                const BLOCK_BUCKETS: usize = 256;
                let nc = nb.div_ceil(BLOCK_BUCKETS);
                let mut fine: Vec<u16> = Vec::with_capacity(nb);
                let mut coarse: Vec<u32> = Vec::with_capacity(nc);
                let fine_slots = &mut fine.spare_capacity_mut()[..nb];
                let coarse_slots = &mut coarse.spare_capacity_mut()[..nc];
                let mut fi = 0usize;
                let mut base = 0usize;
                for bi in 0..nb {
                    let lim = (bi as u64) << FRAG_BUCKET_SHIFT;
                    // SAFETY: identical monotone walk to the wide builder.
                    let rest = unsafe { self.frags.get_unchecked(fi + 1..) };
                    for f in rest {
                        if (f.in_off as u64) > lim {
                            break;
                        }
                        fi += 1;
                    }
                    if bi.is_multiple_of(BLOCK_BUCKETS) {
                        base = fi;
                        coarse_slots[bi / BLOCK_BUCKETS].write(fi as u32);
                    }
                    let delta = fi - base;
                    // Each bucket spans 64 input bytes and a block spans 256
                    // buckets. Valid merge fragments start at distinct byte
                    // offsets, so even one-byte fragments contribute at most
                    // 16,384 indices within a block.
                    debug_assert!(delta <= u16::MAX as usize);
                    fine_slots[bi].write(delta as u16);
                }
                // SAFETY: every fine and coarse slot was initialized above.
                unsafe {
                    fine.set_len(nb);
                    coarse.set_len(nc);
                }
                let fine = storage.retain(fine).as_slice();
                let coarse = storage.retain(coarse).as_slice();
                return PreparedOffsetMap {
                    slots: bytemuck::cast_slice(fine),
                    coarse: coarse.as_ptr() as usize,
                };
            }
            // Every slot is assigned below. Write through spare capacity so
            // the allocator does not zero the index immediately before this
            // pass overwrites it.
            let mut bucket: Vec<u32> = Vec::with_capacity(nb);
            let slots = &mut bucket.spare_capacity_mut()[..nb];
            // Same shape as the lookup walk, and the same reason for writing
            // it as a slice walk rather than an index: fi only ever advances,
            // so the whole build is one pass over the fragments.
            let mut fi = 0usize;
            for (bi, slot) in slots.iter_mut().enumerate() {
                let lim = (bi as u64) << FRAG_BUCKET_SHIFT;
                // SAFETY: `fi` starts at the first fragment and advances only
                // while visiting the slice, so one-past it is at most len.
                let rest = unsafe { self.frags.get_unchecked(fi + 1..) };
                for f in rest {
                    if (f.in_off as u64) > lim {
                        break;
                    }
                    fi += 1;
                }
                slot.write(fi as u32);
            }
            // SAFETY: the loop writes each of the `nb` spare slots exactly once.
            unsafe { bucket.set_len(nb) };
            PreparedOffsetMap {
                slots: bytemuck::cast_slice(storage.retain(bucket).as_slice()),
                coarse: 0,
            }
        })
    }
}

#[cold]
#[inline(never)]
fn no_frag(in_off: u64) -> anyhow::Error {
    anyhow::anyhow!("reference to offset {in_off} does not fall inside any merge fragment")
}

#[cfg(test)]
mod tests {
    use super::{FragMap, MergeFrag, MergeWrite, MergeWritePlanBuilder, OutputSectionId};
    use bald_input_storage::LinkStorage;

    static BYTES: [u8; 8] = [0; 8];

    #[test]
    fn merge_write_coalescing_preserves_input_boundaries_and_gaps() {
        let data = *b"abcdefgh";
        let mut writes = Vec::new();
        // SAFETY: all source ranges in this test are slices of `data`.
        unsafe {
            MergeWrite::new(&data[..1], 0).push_coalesced(&mut writes, 0);
            MergeWrite::new(&data[1..2], 1).push_coalesced(&mut writes, 0);
            assert_eq!(writes.len(), 1);
            assert_eq!(writes[0].bytes(), b"ab");

            // Even adjacent source/output ranges must stay separate when a
            // new input stream starts: addresses alone cannot prove provenance.
            let first_write = writes.len();
            MergeWrite::new(&data[2..3], 2).push_coalesced(&mut writes, first_write);
            MergeWrite::new(&data[3..4], 3).push_coalesced(&mut writes, first_write);
            assert_eq!(writes.len(), 2);
            assert_eq!(writes[1].bytes(), b"cd");

            MergeWrite::new(&data[5..6], 4).push_coalesced(&mut writes, first_write);
            MergeWrite::new(&data[6..7], 6).push_coalesced(&mut writes, first_write);
        }
        assert_eq!(writes.len(), 4);
        assert_eq!(writes[2].bytes(), b"f");
        assert_eq!(writes[2].out_off, 4);
        assert_eq!(writes[3].bytes(), b"g");
        assert_eq!(writes[3].out_off, 6);
    }

    #[test]
    fn merge_write_plan_proves_disjoint_ranges() {
        let section = OutputSectionId::from_u32(0);
        let mut builder = MergeWritePlanBuilder::new(1);
        builder
            .push_rebased(section, vec![MergeWrite::new(&BYTES[..2], 0)], 1, 8)
            .unwrap();
        builder
            .push(section, vec![MergeWrite::new(&BYTES[2..4], 3)], 8)
            .unwrap();
        assert_eq!(builder.finish().groups().len(), 2);
    }

    #[test]
    fn merge_write_coverage_excludes_alignment_holes() {
        for gap in [0, 1, 16] {
            let mut builder = MergeWritePlanBuilder::new(1);
            builder
                .push_rebased(
                    OutputSectionId::from_u32(0),
                    vec![
                        MergeWrite::new(&BYTES[..2], 0),
                        MergeWrite::new(&BYTES[2..4], 2 + gap),
                    ],
                    3,
                    64,
                )
                .unwrap();
            assert_eq!(
                builder.finish().groups()[0].contiguous_range(),
                (gap == 0).then_some((3, 7))
            );
        }
    }

    #[test]
    fn merge_write_plan_rejects_overlapping_groups() {
        let section = OutputSectionId::from_u32(0);
        let mut builder = MergeWritePlanBuilder::new(1);
        builder
            .push(section, vec![MergeWrite::new(&BYTES[..4], 1)], 8)
            .unwrap();
        let error = builder
            .push(section, vec![MergeWrite::new(&BYTES[4..6], 4)], 8)
            .unwrap_err();
        assert!(error.to_string().contains("overlap"));
    }

    #[test]
    fn merge_write_plan_rejects_section_overflow() {
        let mut builder = MergeWritePlanBuilder::new(1);
        let error = builder
            .push(
                OutputSectionId::from_u32(0),
                vec![MergeWrite::new(&BYTES[..4], 5)],
                8,
            )
            .unwrap_err();
        assert!(error.to_string().contains("exceed"));
    }

    #[test]
    fn compact_fragment_radix_matches_wide_across_blocks() {
        // One-byte fragments are the maximum possible fine-index density.
        // Crossing 65,536 fragments also proves that a compact block's u16
        // delta is combined with, rather than truncating, its u32 base.
        let frags: Vec<MergeFrag> = (0..70_000u32)
            .map(|i| MergeFrag {
                in_off: i,
                out_off: i.wrapping_mul(3),
                len: 1,
                owned: true,
            })
            .collect();
        let storage = LinkStorage::new();
        let wide_frags = storage.retain(frags.clone()).as_slice();
        let compact_frags = storage.retain(frags).as_slice();
        let wide = FragMap::new(&storage, OutputSectionId::from_u32(0), wide_frags, false);
        let compact = FragMap::new(&storage, OutputSectionId::from_u32(0), compact_frags, true);

        for offset in 0..70_000u64 {
            assert_eq!(
                compact.map_offset(offset).unwrap(),
                wide.map_offset(offset).unwrap(),
                "offset {offset}",
            );
        }
        assert!(compact.map_offset(70_000).is_err());
        assert!(wide.map_offset(70_000).is_err());
    }
}
