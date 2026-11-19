//! Output-section and merge-fragment data structures.

use anyhow::Result;
use bald_address_domains::{FileOffset, Lma};
use bald_elf_types::{PF_R, PF_W, PF_X, SHF_EXECINSTR, SHF_WRITE, SHT_NOBITS};
use bald_error::InternalErrorExt as _;
use bald_input_storage::LinkStorage;
use bald_merge_radix::{BLOCK_BUCKETS, FRAG_BUCKET_SHIFT, PreparedOffsetMap};
use bald_output_section_bits::{BackendMetadata, HostedInputs, ScriptInputPolicy};
use bald_parallel_write::SeededOnce;
use std::mem::MaybeUninit;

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

bald_id::id_indexes!(OutputSectionId => OutputSection);

#[derive(Clone)]
pub struct OutputSection {
    pub name: Box<[u8]>,
    pub flags: u64,
    pub sh_type: u32,
    /// Script command index plus one, or a combined backend owner (high bit).
    pub script_command: Option<std::num::NonZeroU32>,
    pub align: u64,
    pub size: u64,
    /// SHF_MERGE record size retained by partial links; final links emit zero.
    pub entsize: u64,
    /// Assigned virtual address.
    pub addr: u64,
    /// Assigned LOAD address — where the image is loaded, as opposed to
    /// where it runs. The two differ only when a linker script gives the
    /// section an `AT` address: firmware runs `.data` from RAM but is
    /// flashed with it sitting after `.text` in ROM. Equal to `addr`
    /// everywhere else.
    pub lma: Lma,
    /// Assigned file offset (for NOBITS: position where it would start).
    pub offset: FileOffset,
    /// Built-in ordering ranks (currently 0 through 100).
    pub rank: u16,
    /// GNU NUMA node; meaningful only with SHF_GNU_MBIND.
    pub mbind_node: u16,
    pub inputs: HostedInputs,
    /// The first live description of this name, used by named script expressions.
    pub script_name_primary: bool,
    pub backend_metadata: BackendMetadata,
    pub script_input_policy: ScriptInputPolicy,
}

impl OutputSection {
    #[inline]
    pub fn set_metadata_alignment(&mut self, alignment: u64) {
        self.backend_metadata = BackendMetadata::metadata(
            alignment,
            self.sh_type == bald_elf_types::SHT_PROGBITS && self.name.as_ref() == b".note.gnu.property",
        );
        self.align = self.align.max(self.script_input_policy.subalign().unwrap_or(alignment));
    }

    #[inline]
    pub fn backend_alignment(&self) -> u64 {
        self.backend_metadata.alignment().unwrap_or(self.align)
    }

    #[inline]
    pub fn set_generated_alignment(&mut self, alignment: u64) {
        self.backend_metadata = BackendMetadata::generated(alignment, self.size == 0);
        self.align = self.align.max(alignment);
    }

    #[inline]
    pub fn backend_type(&self) -> u32 {
        if !self.backend_metadata.produced() {
            return self.sh_type;
        }
        match self.name.as_ref() {
            b".note.gnu.property" if self.backend_metadata.progbits_property() => bald_elf_types::SHT_PROGBITS,
            name if name.starts_with(b".note") => bald_elf_types::SHT_NOTE,
            b".gnu.attributes" => 0x6fff_fff5,
            b".riscv.attributes" | b".ARM.attributes" => bald_elf_types::SHT_RISCV_ATTRIBUTES,
            _ => self.sh_type,
        }
    }

    #[inline]
    pub fn allocated_script_inputs(&self) -> bool {
        self.script_input_policy.allocated()
    }

    #[inline]
    pub fn remember_script_input_type(&mut self, kind: Option<u32>) {
        self.script_input_policy.set_input_type(kind);
    }

    #[inline]
    pub fn script_input_type(&self) -> Option<u32> {
        self.script_input_policy.input_type(self.sh_type)
    }

    pub fn script_index(&self) -> Option<usize> {
        self.script_command.filter(|command| command.get() & (1 << 31) == 0).map(|command| (command.get() - 1) as usize)
    }
    /// Combined payloads retain independent writer spans without another ELF header.
    pub fn combined_host(&self) -> Option<OutputSectionId> {
        self.script_command
            .filter(|id| id.get() & (1 << 31) != 0)
            .map(|id| OutputSectionId::from_usize_unchecked(((id.get() & !(1 << 31)) - 1) as usize))
    }
    pub fn combine_with(&mut self, host: OutputSectionId, tail: bool) {
        assert!(host.index() < (1 << 31) - 1);
        self.script_command = std::num::NonZeroU32::new((host.index() as u32 + 1) | (1 << 31));
        self.inputs.set_combined_tail(tail);
        self.script_name_primary = false;
    }
    pub fn ignores_input_contents(&self) -> bool {
        self.inputs.cleared()
    }
    pub fn is_nobits(&self) -> bool {
        self.sh_type == SHT_NOBITS
    }
    pub fn perm(&self) -> u32 {
        segment_perm(self.flags)
    }
    /// LLD honors ARM/AArch64's execute-only contributor guarantee, including
    /// when a script places the section. GNU retains readable LOAD segments.
    #[inline]
    pub fn perm_for(&self, lld: bool) -> u32 {
        if lld && self.flags & 0x2000_0000 != 0 { self.perm() & !PF_R } else { self.perm() }
    }
}

#[cfg(target_pointer_width = "64")]
const _: [(); 88] = [(); std::mem::size_of::<OutputSection>()];

/// The p_flags a section with these sh_flags needs.
pub fn segment_perm(flags: u64) -> u32 {
    let mut p = PF_R;
    if flags & SHF_WRITE != 0 {
        p |= PF_W;
    }
    if flags & SHF_EXECINSTR != 0 {
        p |= PF_X;
    }
    p
}

/// One fragment of a mergeable input section: where it came from, where the
/// deduplicated copy lives, and whether this input is the one that first
/// defined it (the owner writes the output bytes; duplicates write nothing).
#[derive(Clone, Copy, bytemuck::Zeroable)]
pub struct MergeFrag {
    /// GC removed this copy's bytes; its input extent still bounds lookups.
    pub discarded: bool,
    pub in_off: u32,
    pub out_off: u32,
    pub len: u32,
    pub owned: bool,
    /// The dedup shard whose region `out_off` starts in, until rebased. It
    /// fills padding, and lets the rebase walk each table in order instead
    /// of scattering through it shard by shard (3 CPU-s on Clang debug).
    pub shard: u8,
}

const _: [(); 16] = [(); std::mem::size_of::<MergeFrag>()];

/// One already-deduplicated SHF_MERGE copy. Link storage retains the source
/// mapping, and distinct records own disjoint output ranges.
#[derive(Clone, Copy)]
pub struct MergeWrite<'link> {
    /// The first byte of an input-mapping range retained for `'link`.
    /// Keeping a thin reference plus the checked u32 length preserves the
    /// original 16-byte hot record while letting Rust derive Send/Sync.
    src: &'link u8,
    pub out_off: u32,
    len: u32,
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

    /// The source length cannot be changed independently of its pointer.
    ///
    /// ```compile_fail
    /// use bald_layout_merge_types::MergeWrite;
    /// let mut write = MergeWrite::new(&[1, 2], 0);
    /// write.len = 100;
    /// ```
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
    unsafe fn try_coalesce(&mut self, next: Self) -> bool {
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

#[derive(Clone)]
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
        unsafe { (self.writes.get_unchecked(0), self.writes.get_unchecked(self.writes.len() - 1)) }
    }
}

/// Retained merge writes whose relative ranges are non-empty, ordered,
/// disjoint, and contained by their output sections. Keeping the groups
/// behind this capability lets the output hot path use unchecked disjoint
/// slices without re-walking every write after layout has finished.
#[derive(Clone, Default)]
pub struct MergeWritePlan<'link> {
    groups: Vec<MergeWriteGroup<'link>>,
}

impl<'link> MergeWritePlan<'link> {
    /// `clone`, copying each group's writes on the pool: a debug link's
    /// string tables hold hundreds of millions (TensorFlow debug: 96 ms
    /// on one thread).
    pub fn par_clone(&self) -> Self {
        use rayon::prelude::*;
        let groups = self.groups.iter().map(|group| MergeWriteGroup {
            outsec: group.outsec,
            writes: group.writes.par_iter().copied().collect(),
            contiguous: group.contiguous,
        });
        Self { groups: groups.collect() }
    }

    #[inline]
    pub fn groups(&self) -> &[MergeWriteGroup<'link>] {
        &self.groups
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.groups.is_empty()
    }

    /// Append one stream, already at its final offsets (a script's merged
    /// block), to a finished plan. Returns the group's index.
    pub fn push_group(
        &mut self,
        outsec: OutputSectionId,
        writes: Vec<MergeWrite<'link>>,
        section_size: u64,
    ) -> Result<usize> {
        let group = validated(outsec, writes, 0, section_size)?;
        self.place(None, group)
    }

    /// Move group `index` so its first write starts at `first`, keeping the
    /// spacing of its writes.
    pub fn move_group(&mut self, index: usize, first: u32, section_size: u64) -> Result<()> {
        let group = self.groups.get(index).internal_context("internal error: moved merge group is missing")?;
        let from = group.writes[0].out_off;
        let writes = group.writes.iter().map(|w| MergeWrite { out_off: w.out_off - from, ..*w }).collect();
        let moved = validated(group.outsec, writes, first, section_size)?;
        self.place(Some(index), moved).map(drop)
    }

    /// Put `group` at `index`, or after the others, if it overlaps none of
    /// the others in its section.
    fn place(&mut self, index: Option<usize>, group: MergeWriteGroup<'link>) -> Result<usize> {
        let range = |g: &MergeWriteGroup<'_>| {
            let (first, last) = g.first_and_last();
            (first.out_off, last.out_off + last.len)
        };
        let (start, end) = range(&group);
        let overlaps = self.groups.iter().enumerate().any(|(i, other)| {
            let (from, to) = range(other);
            Some(i) != index && other.outsec == group.outsec && from < end && start < to
        });
        if overlaps {
            return Err(bald_error::internal("internal error: retained merge write ranges overlap"));
        }
        match index {
            Some(index) => self.groups[index] = group,
            None => self.groups.push(group),
        }
        Ok(index.unwrap_or(self.groups.len() - 1))
    }
}

/// One stream as a group, its offsets moved by `base` and checked.
fn validated<'link>(
    outsec: OutputSectionId,
    writes: Vec<MergeWrite<'link>>,
    base: u32,
    section_size: u64,
) -> Result<MergeWriteGroup<'link>> {
    let mut builder = MergeWritePlanBuilder::new(outsec.index() + 1);
    builder.push_rebased(outsec, writes, base, section_size)?;
    builder.groups.pop().internal_context("internal error: a merged block has no writes")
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
        Self { groups: Vec::new(), section_ends: Vec::new(), output_section_count }
    }

    /// Rebase and validate one already-collected write stream in one pass.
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
        self.groups.push(MergeWriteGroup { outsec, writes, contiguous });
        Ok(())
    }

    /// Validate a stream whose offsets are already final. Used only for the
    /// GC-compacted streams rebuilt from fragment maps.
    pub fn push(&mut self, outsec: OutputSectionId, writes: Vec<MergeWrite<'link>>, section_size: u64) -> Result<()> {
        self.push_rebased(outsec, writes, 0, section_size)
    }

    pub fn finish(self) -> MergeWritePlan<'link> {
        MergeWritePlan { groups: self.groups }
    }
}

/// One-time radix storage without enlarging the relocation-hot `FragMap`.
///
/// Before initialization the slot carries the link owner needed by the cold
/// builder. `Once` gives its initializer exclusive access, which lets the
/// builder overwrite those same bytes with the prepared radix. Afterward hot
/// lookups read only the radix; the owner already retains all of its arrays.
type LinkBucket<'link> = SeededOnce<&'link LinkStorage, PreparedOffsetMap<'link>>;

const _: [(); std::mem::size_of::<std::sync::OnceLock<PreparedOffsetMap<'static>>>()] =
    [(); std::mem::size_of::<LinkBucket<'static>>()];
const _: [(); std::mem::align_of::<std::sync::OnceLock<PreparedOffsetMap<'static>>>()] =
    [(); std::mem::align_of::<LinkBucket<'static>>()];

/// A fragment table whose final pass (expanding scan-order dedup results, or
/// adding shard bases) runs on first use. Most tables are first needed by
/// relocation apply, inside the parallel write, rather than on the layout's
/// critical path (Clang debug: 120 ms of 12-core expansion at that barrier).
/// Whole-section duplicates share one, so the pass runs once.
pub struct LazyFrags<'link> {
    len: usize,
    /// The table's fragment 0, known before the table is finished: section
    /// symbols name offset zero and must not force the whole table.
    first: Option<MergeFrag>,
    frags: std::sync::OnceLock<FinishedFrags<'link>>,
    finish: std::sync::Mutex<Option<FinishFrags<'link>>>,
}

/// A finished table, and its radix when the pass that finished it built one.
pub type FinishedFrags<'link> = (&'link [MergeFrag], Option<PreparedOffsetMap<'link>>);

type FinishFrags<'link> = Box<dyn FnOnce() -> FinishedFrags<'link> + Send + 'link>;

impl<'link> LazyFrags<'link> {
    /// Defer a fragment table and its optional prebuilt lookup radix.
    ///
    /// # Safety
    /// `finish` must return a nonempty fragment table of `len` entries. Any
    /// prebuilt radix must be nonempty and map each bucket to an in-bounds
    /// fragment index in that same table; compact bases must cover all fine
    /// slots. Lookups trust these invariants without checking them again.
    /// ```compile_fail,E0133
    /// use bald_layout_merge_types::LazyFrags;
    /// let invalid = LazyFrags::new(0, None, || (&[], None));
    /// ```
    pub unsafe fn new(
        len: usize,
        first: Option<MergeFrag>,
        finish: impl FnOnce() -> FinishedFrags<'link> + Send + 'link,
    ) -> Self {
        Self { len, first, frags: std::sync::OnceLock::new(), finish: std::sync::Mutex::new(Some(Box::new(finish))) }
    }

    #[inline]
    pub fn get(&self) -> &'link [MergeFrag] {
        self.finished().0
    }

    fn finished(&self) -> FinishedFrags<'link> {
        *self.frags.get_or_init(|| {
            let finish = self.finish.lock().unwrap().take();
            // `OnceLock` admits one initializer, which takes the only closure.
            // If it panics, a retry must not publish an empty table: lookups
            // rely on a nonempty table when making unchecked accesses.
            finish.expect("merge fragment initializer previously failed")()
        })
    }
}

pub struct FragMap<'link> {
    pub outsec: OutputSectionId,
    /// Fragments in input order, arena-backed (one table per mergeable
    /// input section, alive for the rest of the link). A lazy map stores
    /// its table here while building the radix, before any lookup reads it.
    frags: std::cell::UnsafeCell<&'link [MergeFrag]>,
    lazy: Option<&'link LazyFrags<'link>>,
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
    /// thousands of merge references, and a binary search would pay ~17
    /// mispredicting probes each where typical windows hold 2-3 string
    /// fragments. Lazy because links whose merge sections take few or no
    /// offset lookups (named merge symbols resolve through the precomputed
    /// value table) would pay the build for nothing.
    bucket: LinkBucket<'link>,
}

// SAFETY: a lazy map's `frags` is written once, inside the radix `Once`
// initializer, and read by lookups only after that `Once` completed; eager
// maps never write it. `fragments` reads lazy tables through `LazyFrags`.
unsafe impl Sync for FragMap<'_> {}

impl<'link> FragMap<'link> {
    pub fn new(
        storage: &'link LinkStorage,
        outsec: OutputSectionId,
        frags: &'link [MergeFrag],
        compact_bucket: bool,
    ) -> Self {
        Self::with_owner(storage, outsec, frags, compact_bucket, true)
    }

    pub fn alias(
        storage: &'link LinkStorage,
        outsec: OutputSectionId,
        frags: &'link [MergeFrag],
        compact_bucket: bool,
    ) -> Self {
        Self::with_owner(storage, outsec, frags, compact_bucket, false)
    }

    fn with_owner(
        storage: &'link LinkStorage,
        outsec: OutputSectionId,
        frags: &'link [MergeFrag],
        compact_bucket: bool,
        whole_owner: bool,
    ) -> Self {
        assert!(!frags.is_empty(), "fragment maps require a fragment");
        FragMap {
            outsec,
            frags: std::cell::UnsafeCell::new(frags),
            lazy: None,
            whole_owner,
            compact_bucket,
            bucket: LinkBucket::new(storage),
        }
    }

    /// A map over a table finished on first use. `whole_owner` is false for
    /// a whole-section duplicate sharing the first occurrence's table.
    pub fn lazy(
        storage: &'link LinkStorage,
        outsec: OutputSectionId,
        frags: &'link LazyFrags<'link>,
        compact_bucket: bool,
        whole_owner: bool,
    ) -> Self {
        FragMap {
            outsec,
            frags: std::cell::UnsafeCell::new(&[]),
            lazy: Some(frags),
            whole_owner,
            compact_bucket,
            bucket: LinkBucket::new(storage),
        }
    }

    /// The same map with its lazy lookup accelerator not yet built.
    pub fn duplicate(&self, storage: &'link LinkStorage) -> Self {
        FragMap {
            outsec: self.outsec,
            frags: std::cell::UnsafeCell::new(match self.lazy {
                Some(_) => &[],
                None => self.fragments(),
            }),
            lazy: self.lazy,
            whole_owner: self.whole_owner,
            compact_bucket: self.compact_bucket,
            bucket: LinkBucket::new(storage),
        }
    }

    #[inline]
    pub fn owns_fragments(&self) -> bool {
        self.whole_owner
    }

    /// The number of fragments, without finishing a lazy table.
    #[inline]
    pub fn fragment_count(&self) -> usize {
        self.lazy.map_or_else(|| self.fragments().len(), |lazy| lazy.len)
    }

    /// The first fragment, without finishing a lazy table.
    #[inline]
    pub fn first_fragment(&self) -> Option<MergeFrag> {
        match self.lazy {
            Some(lazy) => lazy.first,
            None => self.fragments().first().copied(),
        }
    }

    #[inline]
    pub fn fragments(&self) -> &'link [MergeFrag] {
        match self.lazy {
            Some(lazy) => lazy.get(),
            // SAFETY: an eager map's table is never written after `new`.
            None => unsafe { *self.frags.get() },
        }
    }

    /// Map an input-section offset to its absolute output address.
    #[inline]
    pub fn map_addr(&self, outsecs: &[OutputSection], in_off: u64) -> Result<u64> {
        Ok(outsecs[self.outsec].addr + self.map_offset(in_off)?)
    }

    /// Map an input-section offset to its byte offset within the output
    /// section (i.e. `map_addr` without the section base). Callers that resolve
    /// many references into one merge section — the apply pass, once per
    /// relocation — look the base up once and add it, keeping this out of the
    /// hot path.
    #[inline]
    /// Named symbols in collected fragments have no output symbol-table record.
    pub fn is_discarded(&self, in_off: u64) -> bool {
        let frags = self.fragments();
        frags
            .partition_point(|f| u64::from(f.in_off) <= in_off)
            .checked_sub(1)
            .is_some_and(|index| frags[index].discarded)
    }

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
    pub unsafe fn map_offset_prepared(&self, bucket: PreparedOffsetMap<'link>, in_off: u64) -> Result<u64> {
        // The index is built once per merge section and read millions of
        // times. Both the build and the error path are outlined so this is
        // small enough to inline into the relocation applier.
        // Clamp offsets past the last bucket onto it: the forward walk
        // still lands on the last fragment at or below the target.
        let compact = bucket.coarse() != 0;
        let bucket_len =
            if compact { bucket.slots().len() / size_of::<u16>() } else { bucket.slots().len() / size_of::<u32>() };
        let b = ((in_off >> FRAG_BUCKET_SHIFT) as usize).min(bucket_len.wrapping_sub(1));
        // Every FragMap comes from a validated non-empty SHF_MERGE section;
        // its prepared radix therefore has at least one bucket, and every
        // bucket entry is a fragment index written by `build_bucket`.
        // SAFETY: the prepared radix proves the radix `Once` completed,
        // publishing a lazy map's table.
        let frags = unsafe { *self.frags.get() };
        debug_assert!(bucket_len != 0 && !frags.is_empty());
        // SAFETY: `b` is clamped to the non-empty slot table. A compact map
        // retains both allocations when it is built, and its coarse table has
        // one entry for every (possibly partial) group of 256 fine slots.
        let start = unsafe {
            if compact {
                let fine = bucket.slots().as_ptr().cast::<u16>();
                let coarse = bucket.coarse() as *const u32;
                *coarse.add(b >> 8) + *fine.add(b) as u32
            } else {
                *bucket.slots().as_ptr().cast::<u32>().add(b)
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
        let rest = unsafe { frags.get_unchecked(start + 1..) };
        for f in rest {
            if (f.in_off as u64) > in_off {
                break;
            }
            i += 1;
        }
        // SAFETY: the radix supplied an in-range starting index and the loop
        // advances `i` only while visiting another element of `frags`.
        let f = unsafe { *frags.get_unchecked(i) };
        // A target before the first fragment wraps the subtraction and
        // fails the length test.
        let delta = in_off.wrapping_sub(f.in_off as u64);
        // An end label names the end of the final fragment, even when
        // deduplication put that fragment before other output bytes.
        if !f.discarded && (delta < f.len as u64 || (i + 1 == frags.len() && delta == f.len as u64)) {
            return Ok(f.out_off as u64 + delta);
        }
        Err(no_frag(in_off))
    }

    #[cold]
    #[inline(never)]
    fn build_bucket(&self) -> PreparedOffsetMap<'link> {
        self.bucket.get_or_init(|storage| {
            let (frags, built) = match self.lazy {
                Some(lazy) => lazy.finished(),
                None => (self.fragments(), None),
            };
            if self.lazy.is_some() {
                // SAFETY: the radix `Once` admits one initializer, and no
                // lookup reads `frags` before that `Once` completes.
                unsafe { *self.frags.get() = frags };
            }
            if let Some(built) = built {
                return built;
            }
            let Some(last) = frags.last() else {
                return PreparedOffsetMap::EMPTY;
            };
            let nb = (last.in_off as usize >> FRAG_BUCKET_SHIFT) + 1;
            // ClickHouse's largest map took 9 ms to index on the worker that
            // first needed it, while the others waited: a large index is
            // built in parallel ranges, each starting from a binary search.
            const RANGE: usize = 1 << 14;
            let workers = RadixWorkers::reserve(if nb >= 4 * RANGE { nb.div_ceil(RANGE) } else { 1 });
            let range =
                if workers.0 == 0 { RANGE } else { nb.div_ceil(workers.0 + 1).div_ceil(BLOCK_BUCKETS) * BLOCK_BUCKETS };
            if self.compact_bucket {
                let nc = nb.div_ceil(BLOCK_BUCKETS);
                let mut fine: Vec<u16> = Vec::with_capacity(nb);
                let mut coarse: Vec<u32> = Vec::with_capacity(nc);
                let fine_slots = &mut fine.spare_capacity_mut()[..nb];
                let coarse_slots = &mut coarse.spare_capacity_mut()[..nc];
                let fill = |first: usize, fine: &mut [MaybeUninit<u16>], coarse: &mut [MaybeUninit<u32>]| {
                    let mut fi = first_fragment(frags, first);
                    let mut base = 0usize;
                    for (offset, slot) in fine.iter_mut().enumerate() {
                        let bi = first + offset;
                        fi = advance_fragment(frags, fi, bi);
                        if bi.is_multiple_of(BLOCK_BUCKETS) {
                            base = fi;
                            coarse[offset / BLOCK_BUCKETS].write(fi as u32);
                        }
                        let delta = fi - base;
                        // Each bucket spans 64 input bytes and a block spans 256
                        // buckets. Valid merge fragments start at distinct byte
                        // offsets, so even one-byte fragments contribute at most
                        // 16,384 indices within a block.
                        debug_assert!(delta <= u16::MAX as usize);
                        slot.write(delta as u16);
                    }
                };
                if workers.0 != 0 {
                    std::thread::scope(|scope| {
                        let mut chunks =
                            fine_slots.chunks_mut(range).zip(coarse_slots.chunks_mut(range / BLOCK_BUCKETS));
                        let first = chunks.next().unwrap();
                        for (index, (fine, coarse)) in chunks.enumerate() {
                            let fill = &fill;
                            scope.spawn(move || fill((index + 1) * range, fine, coarse));
                        }
                        fill(0, first.0, first.1);
                    });
                } else {
                    fill(0, fine_slots, coarse_slots);
                }
                // SAFETY: every fine and coarse slot was initialized above.
                unsafe {
                    fine.set_len(nb);
                    coarse.set_len(nc);
                }
                let fine = storage.retain(fine).as_slice();
                let coarse = storage.retain(coarse).as_slice();
                return PreparedOffsetMap::compact(fine, coarse);
            }
            // Every slot is assigned below. Write through spare capacity so
            // the allocator does not zero the index immediately before this
            // pass overwrites it.
            let mut bucket: Vec<u32> = Vec::with_capacity(nb);
            let slots = &mut bucket.spare_capacity_mut()[..nb];
            let fill = |first: usize, slots: &mut [MaybeUninit<u32>]| {
                let mut fi = first_fragment(frags, first);
                for (offset, slot) in slots.iter_mut().enumerate() {
                    fi = advance_fragment(frags, fi, first + offset);
                    slot.write(fi as u32);
                }
            };
            if workers.0 != 0 {
                std::thread::scope(|scope| {
                    let mut chunks = slots.chunks_mut(range);
                    let first = chunks.next().unwrap();
                    for (index, slots) in chunks.enumerate() {
                        let fill = &fill;
                        scope.spawn(move || fill((index + 1) * range, slots));
                    }
                    fill(0, first);
                });
            } else {
                fill(0, slots);
            }
            // SAFETY: the fills write each of the `nb` spare slots exactly once.
            unsafe { bucket.set_len(nb) };
            PreparedOffsetMap::wide(storage.retain(bucket).as_slice())
        })
    }
}

// Rayon may steal another lookup while its current job holds this map's Once.
// Isolated fills cannot reenter it. Share one bounded auxiliary thread budget
// across maps, and let competing initializers fill serially rather than wait.
static RADIX_WORKERS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
struct RadixWorkers(usize);
impl RadixWorkers {
    fn reserve(ranges: usize) -> Self {
        use std::sync::atomic::Ordering::Relaxed;
        if ranges <= 1 {
            return Self(0);
        }
        let budget = rayon::current_num_threads().saturating_sub(1);
        let mut reserved = 0;
        if ranges > 1 {
            let _ = RADIX_WORKERS.try_update(Relaxed, Relaxed, |active| {
                reserved = ranges.saturating_sub(1).min(budget.saturating_sub(active));
                Some(active + reserved)
            });
        }
        Self(reserved)
    }
}
impl Drop for RadixWorkers {
    fn drop(&mut self) {
        if self.0 != 0 {
            RADIX_WORKERS.fetch_sub(self.0, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

/// The fragment a walk of the buckets would reach just before bucket
/// `bucket`: the last starting at or before the previous bucket's start, or
/// the first fragment.
fn first_fragment(frags: &[MergeFrag], bucket: usize) -> usize {
    let Some(previous) = bucket.checked_sub(1) else {
        return 0;
    };
    let lim = (previous as u64) << FRAG_BUCKET_SHIFT;
    frags.partition_point(|f| u64::from(f.in_off) <= lim).saturating_sub(1)
}

/// Advance `fi` to the last fragment starting at or before bucket
/// `bucket`'s first byte; it only ever moves forward.
#[inline]
fn advance_fragment(frags: &[MergeFrag], mut fi: usize, bucket: usize) -> usize {
    let lim = (bucket as u64) << FRAG_BUCKET_SHIFT;
    // SAFETY: `fi` is a fragment index, so one past it is at most len.
    let rest = unsafe { frags.get_unchecked(fi + 1..) };
    for f in rest {
        if u64::from(f.in_off) > lim {
            break;
        }
        fi += 1;
    }
    fi
}

#[cold]
#[inline(never)]
fn no_frag(in_off: u64) -> anyhow::Error {
    anyhow::anyhow!("reference to offset {in_off} does not fall inside any merge fragment")
}

#[cfg(target_pointer_width = "64")]
const _: [(); 88] = [(); std::mem::size_of::<OutputSection>()];

/// Give backend payloads the addresses of their shared output-section span.
pub fn place_combined(outsecs: &mut [OutputSection]) {
    for index in 0..outsecs.len() {
        if let Some(host) = outsecs[index].combined_host() {
            let within =
                if outsecs[index].inputs.combined_tail() { outsecs[host].size - outsecs[index].size } else { 0 };
            outsecs[index].addr = outsecs[host].addr + within;
            outsecs[index].lma = outsecs[host].lma + within;
            outsecs[index].offset = outsecs[host].offset + within;
        }
    }
}
