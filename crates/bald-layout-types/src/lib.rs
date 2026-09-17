//! Layout data model shared by the binning, dynamic-shape, address, and
//! output crates: output sections, placements, GOT/IPLT tables, DynInfo,
//! the merged-fragment maps, and the final Layout.

use bald_layout_merge_types::{
    FragMap, LinkOrderTarget, MergeMapId, MergeWritePlan, OutputSection, OutputSectionId,
};
use bald_layout_script_types::{EhFrames, MemoryRegionUsage, ScriptWrite};
use rustc_hash::{FxHashMap, FxHashSet};

use bald_elf::Arch;
use bald_elf_abi::{Phdr, Rela, Sym};
use bald_input_types::{
    DynamicSymbolId, FileId, GlobalId, InputSectionId, InputSymbolId, SectionRelocationId,
    SymbolId, SymbolValue,
};

pub const BASE_ADDR: u64 = 0x40_0000;
pub const PAGE: u64 = 0x1000;
/// aarch64 variant-1 TLS reserves a two-word thread control block between
/// the thread pointer and the first static TLS block.
pub const TCB_SIZE_AARCH64: u64 = 16;
pub const EHDR_SIZE: u64 = 64;
pub const PHDR_SIZE: u64 = 56;
pub const SHDR_SIZE: u64 = 64;

/// The same three, and the symbol entry, at the width the target writes.
///
/// bald lays out and computes in 64 bits whatever the target is; these are
/// the sizes of what actually reaches the file, which is where the two
/// classes differ. Keeping them as functions of the architecture — rather
/// than a second set of constants — means a 32-bit link cannot silently use
/// a 64-bit size somewhere the compiler would not notice.
pub const fn ehdr_size(arch: bald_elf::Arch) -> u64 {
    if arch.is_32bit() { 52 } else { EHDR_SIZE }
}
pub const fn phdr_size(arch: bald_elf::Arch) -> u64 {
    if arch.is_32bit() { 32 } else { PHDR_SIZE }
}
pub const fn shdr_size(arch: bald_elf::Arch) -> u64 {
    if arch.is_32bit() { 40 } else { SHDR_SIZE }
}
pub const fn sym_size(arch: bald_elf::Arch) -> u64 {
    if arch.is_32bit() { 16 } else { 24 }
}

/// Either a real output section or a non-output placement state.
///
/// A transparent wrapper keeps `Placement` ABI- and cache-identical while
/// preventing its sentinels from being passed as arbitrary section indices.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PlacementTarget(u32);

impl PlacementTarget {
    const DROPPED: Self = Self(u32::MAX);
    const EH_FRAME: Self = Self(u32::MAX - 1);
    const MERGE: Self = Self(u32::MAX - 2);

    /// Number of output-section IDs representable without colliding with a
    /// placement-state tag.
    pub const OUTPUT_SECTION_CAPACITY: u64 = Self::MERGE.0 as u64;

    #[inline]
    pub const fn output(section: OutputSectionId) -> Self {
        Self(section.get())
    }

    #[inline]
    pub const fn output_section(self) -> Option<OutputSectionId> {
        if self.0 < Self::MERGE.0 {
            Some(OutputSectionId::from_u32(self.0))
        } else {
            None
        }
    }

    /// Index a table whose preceding control flow established that this is a
    /// real output section. The assertion is free in release builds.
    #[inline]
    pub fn output_index(self) -> usize {
        debug_assert!(self.output_section().is_some());
        self.0 as usize
    }
}

impl From<OutputSectionId> for PlacementTarget {
    fn from(section: OutputSectionId) -> Self {
        Self::output(section)
    }
}

const _: [(); std::mem::size_of::<u32>()] = [(); std::mem::size_of::<PlacementTarget>()];

pub const DROPPED: PlacementTarget = PlacementTarget::DROPPED;
/// Placement marker for input .eh_frame sections: they are not copied
/// wholesale but rebuilt fragment by fragment (see eh_frame.rs).
pub const EH_FRAME_SEC: PlacementTarget = PlacementTarget::EH_FRAME;
/// Placement marker for SHF_MERGE sections: contents deduplicate at
/// fragment granularity; addresses go through `Layout::sections.merge` maps.
pub const MERGE_SEC: PlacementTarget = PlacementTarget::MERGE;

#[derive(Clone, Copy)]
pub struct Placement {
    /// A real `Layout::sections.outsecs` index or a typed non-output state.
    pub out_sec: PlacementTarget,
    /// Byte offset within the output section.
    pub offset: u64,
}

impl Placement {
    /// Decode `offset` as a merge-map ID after `out_sec == MERGE_SEC` has
    /// established this placement's representation.
    #[inline(always)]
    pub const fn merge_map(self) -> MergeMapId {
        debug_assert!(self.out_sec.0 == PlacementTarget::MERGE.0);
        debug_assert!(self.offset <= u32::MAX as u64);
        MergeMapId::from_usize_unchecked(self.offset as usize)
    }

    /// Install the finalized map identity for an SHF_MERGE placement.
    #[inline(always)]
    pub fn set_merge_map(&mut self, map: MergeMapId) {
        debug_assert!(self.out_sec.0 == PlacementTarget::MERGE.0);
        self.offset = u64::from(map.get());
    }
}

/// riscv64 linker relaxation removes instruction bytes from sections (an
/// `auipc+jalr` call collapses to `jal`, a `lui+addi` pair to a
/// gp-relative `addi`, and R_RISCV_ALIGN padding shrinks to the minimum).
/// This records, per input section, the byte ranges deleted — sorted, non
/// overlapping — so every symbol value, relocation offset, and copied byte
/// downstream maps through the same view. Empty for every non-relaxed
/// section (and every x86-64/aarch64 link), where all maps are the identity.
/// A section's deletions: sorted `(start offset, byte count)` ranges, plus a
/// prefix sum `cum` where `cum[k]` is the total bytes deleted by `dels[..k]`.
/// The prefix sum lets `remap` binary-search instead of scanning every deletion
/// on every relocation (a large relaxed section has thousands of both).
#[derive(Clone, PartialEq, Eq)]
pub struct SectionDels {
    pub dels: Vec<(u32, u32)>,
    /// Input offsets of the low-part instructions whose high part was
    /// deleted, each with the base register it now reads from: `gp` (x3) for
    /// a small-data access, `tp` (x4) for a thread-local one. Sorted by
    /// offset. Empty unless riscv64 relaxation rewrote such an access.
    pub rebase: Vec<(u32, u8)>,
    cum: Vec<u32>,
}

impl SectionDels {
    /// Remap a relocation stream without searching the same deletion ranges
    /// repeatedly. Backward offsets retain the random-access mapping semantics.
    pub fn remapper(&self) -> SectionRemapper<'_> {
        SectionRemapper {
            section: self,
            next: 0,
            removed: 0,
            previous: 0,
            rebase_next: 0,
        }
    }

    pub fn new(dels: Vec<(u32, u32)>) -> Self {
        Self::with_rebase(dels, Vec::new())
    }

    pub fn with_rebase(dels: Vec<(u32, u32)>, rebase: Vec<(u32, u8)>) -> Self {
        let mut cum = Vec::with_capacity(dels.len() + 1);
        let mut acc = 0u32;
        cum.push(0);
        for &(_, c) in &dels {
            acc += c;
            cum.push(acc);
        }
        SectionDels { dels, rebase, cum }
    }

    /// Whether a deletion begins exactly at `off` — i.e. whether the
    /// instruction that was there is gone.
    #[inline]
    pub fn deleted_at(&self, off: u64) -> bool {
        self.dels
            .binary_search_by_key(&(off as u32), |&(o, _)| o)
            .is_ok()
    }

    /// Whether relaxation left this relocation site with nothing an emitted
    /// record could describe: the instruction was deleted, or it now reads
    /// from `gp`/`tp` and no relocation type spells that. GNU ld writes
    /// R_RISCV_NONE over such records; bald leaves them out, so every record
    /// it emits describes the image.
    #[inline]
    pub fn erased(&self, off: u64) -> bool {
        self.deleted_at(off) || self.rebased(off).is_some()
    }

    /// The base register the low part at input offset `off` now reads from,
    /// if relaxation rebased it.
    #[inline]
    pub fn rebased(&self, off: u64) -> Option<u8> {
        if self.rebase.is_empty() {
            return None;
        }
        self.rebase
            .binary_search_by_key(&(off as u32), |&(o, _)| o)
            .ok()
            .map(|i| self.rebase[i].1)
    }

    /// Output offset of the input byte at `off` within this section. Binary
    /// searches the deletions ending at/before `off` and reads the prefix sum.
    /// Use this in a per-relocation loop after resolving the section once, to
    /// avoid repeating the `(file, shndx)` map lookup that `Deletions::remap`
    /// does on every call.
    #[inline]
    pub fn remap(&self, off: u64) -> u64 {
        let k = self
            .dels
            .partition_point(|&(o, c)| o as u64 + c as u64 <= off);
        off - self.cum[k] as u64
    }
}

pub struct SectionRemapper<'a> {
    section: &'a SectionDels,
    next: usize,
    removed: u64,
    previous: u64,
    rebase_next: usize,
}

impl SectionRemapper<'_> {
    /// Map an offset and read its deletion decision without walking base-register
    /// changes. High-part indexing needs only these two results.
    #[inline]
    pub fn remap_deleted(&mut self, off: u64) -> (u64, bool) {
        let mapped = self.remap(off);
        if off > u32::MAX as u64 {
            return (mapped, self.section.deleted_at(off));
        }
        let off = off as u32;
        let deleted = self
            .section
            .dels
            .get(self.next)
            .is_some_and(|&(start, _)| start == off)
            || self
                .next
                .checked_sub(1)
                .and_then(|i| self.section.dels.get(i))
                .is_some_and(|&(start, _)| start == off);
        (mapped, deleted)
    }

    /// Map a relocation and read its deletion/base-register decisions with
    /// the same forward walk. Backtracks retain the stateless lookup semantics.
    #[inline]
    pub fn relocation(&mut self, off: u64) -> (u64, bool, Option<u8>) {
        let (mapped, deleted) = self.remap_deleted(off);
        if off > u32::MAX as u64 {
            return (mapped, deleted, self.section.rebased(off));
        }
        let off = off as u32;
        while self
            .section
            .rebase
            .get(self.rebase_next)
            .is_some_and(|&(start, _)| start < off)
        {
            self.rebase_next += 1;
        }
        let base = self
            .section
            .rebase
            .get(self.rebase_next)
            .filter(|&&(start, _)| start == off)
            .map(|&(_, base)| base);
        (mapped, deleted, base)
    }

    #[inline]
    pub fn remap(&mut self, off: u64) -> u64 {
        if off < self.previous {
            self.rebase_next = self
                .section
                .rebase
                .partition_point(|&(start, _)| (start as u64) < off);
            self.next = self
                .section
                .dels
                .partition_point(|&(o, c)| o as u64 + c as u64 <= off);
            self.removed = self.section.cum[self.next] as u64;
        } else {
            while let Some(&(start, count)) = self.section.dels.get(self.next) {
                if start as u64 + count as u64 > off {
                    break;
                }
                self.removed += count as u64;
                self.next += 1;
            }
        }
        self.previous = off;
        off - self.removed
    }
}

#[cfg(test)]
mod section_remapper_tests {
    use super::*;

    #[test]
    fn streaming_offsets_match_random_access_at_boundaries_and_backtracks() {
        for ranges in [
            vec![],
            vec![(4, 4)],
            vec![(0, 2), (4, 4), (8, 4), (20, 0), (24, 8)],
        ] {
            let section = SectionDels::with_rebase(ranges, vec![(2, 3), (8, 4), (24, 3)]);
            for interleave in 0..3 {
                let mut cursor = section.remapper();
                let offsets = (0..40).flat_map(|x| [x, x]).chain((0..40).rev()).chain([
                    32,
                    1,
                    24,
                    8,
                    0,
                    100,
                    u32::MAX as u64 + 3,
                    8,
                ]);
                for off in offsets {
                    // Remap-only consumers may interleave with relocation queries.
                    if interleave == 1 {
                        assert_eq!(cursor.remap(off / 2), section.remap(off / 2));
                    } else if interleave == 2 {
                        assert_eq!(
                            cursor.remap_deleted(off / 2),
                            (section.remap(off / 2), section.deleted_at(off / 2))
                        );
                    }
                    assert_eq!(
                        cursor.remap_deleted(off),
                        (section.remap(off), section.deleted_at(off))
                    );
                    assert_eq!(
                        cursor.relocation(off),
                        (
                            section.remap(off),
                            section.deleted_at(off),
                            section.rebased(off)
                        ),
                        "offset {off}"
                    );
                }
            }
        }
    }
}

#[derive(Default, Clone, PartialEq, Eq)]
pub struct Deletions {
    map: FxHashMap<InputSectionId, SectionDels>,
}

impl Deletions {
    pub fn insert(&mut self, section: InputSectionId, deletions: SectionDels) {
        self.map.insert(section, deletions);
    }

    /// Output offset of an input byte at `off`: subtract every deletion that
    /// ends at or before it. Bytes inside a deleted range never survive to be
    /// referenced (deletions cover only removed instruction tails). Deletions
    /// are sorted and non-overlapping, so `o + c` is monotonic — binary-search
    /// the count of deletions ending at/before `off` and read the prefix sum.
    /// Inline: on every non-relaxed link this is one load and a branch, and
    /// it runs once per section symbol in layout.
    #[inline]
    pub fn remap(&self, section: InputSectionId, off: u64) -> u64 {
        // No relaxation (every x86-64/aarch64 link): identity, no map lookup.
        if self.map.is_empty() {
            return off;
        }
        // Section symbols and function-per-section definitions usually name
        // offset zero. Deletions cannot move that boundary, so even a relaxed
        // link can answer without looking up the section's deletion table.
        if off == 0 {
            return 0;
        }
        match self.map.get(&section) {
            Some(sd) => sd.remap(off),
            None => off,
        }
    }
    /// This section's deletions, or `None` when it has none (including every
    /// non-relaxed link). Resolve once, then call `SectionDels::remap` per
    /// relocation to skip the repeated map lookup.
    #[inline]
    pub fn section(&self, section: InputSectionId) -> Option<&SectionDels> {
        self.map.get(&section)
    }
    /// Total bytes removed from a section (its output size shrinks by this).
    pub fn total(&self, section: InputSectionId) -> u64 {
        if self.map.is_empty() {
            return 0;
        }
        self.map
            .get(&section)
            .map(|sd| *sd.cum.last().unwrap_or(&0) as u64)
            .unwrap_or(0)
    }
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
    pub fn deletion_count(&self) -> usize {
        self.map.values().map(|section| section.dels.len()).sum()
    }
    /// Whether a deletion begins exactly at `off` — used to tell whether a
    /// call's `jalr` was removed (i.e. the call relaxed to `jal`).
    pub fn deleted_at(&self, section: InputSectionId, off: u64) -> bool {
        self.map.get(&section).is_some_and(|sd| {
            sd.dels
                .binary_search_by_key(&(off as u32), |&(o, _)| o)
                .is_ok()
        })
    }
    /// A section's relaxed byte image: `input` with every deleted range
    /// removed. Returns `input` unchanged (borrowed) when nothing is deleted.
    /// Inline so the per-copy-job call collapses to the `is_empty` test on
    /// every non-relaxed (x86-64/aarch64) link.
    #[inline]
    pub fn relaxed<'a>(
        &self,
        section: InputSectionId,
        input: &'a [u8],
    ) -> std::borrow::Cow<'a, [u8]> {
        if self.map.is_empty() {
            return std::borrow::Cow::Borrowed(input);
        }
        let Some(sd) = self.map.get(&section) else {
            return std::borrow::Cow::Borrowed(input);
        };
        let mut out = Vec::with_capacity(input.len());
        let mut pos = 0usize;
        for &(o, c) in &sd.dels {
            out.extend_from_slice(&input[pos..o as usize]);
            pos = (o + c) as usize;
        }
        out.extend_from_slice(&input[pos..]);
        std::borrow::Cow::Owned(out)
    }
}

pub struct Segment {
    pub flags: u32,
    /// Range of `Layout::sections.order` covered by this segment.
    pub first: usize,
    pub last: usize,
    pub vaddr: u64,
    /// p_paddr: the load address of the segment's first section. Equal to
    /// `vaddr` unless a script's `AT` moved it.
    pub paddr: u64,
    pub offset: u64,
    pub filesz: u64,
    pub memsz: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum GotTarget {
    Global(GlobalId),
    Local(FileId, SymbolId),
}

impl GotTarget {
    #[inline]
    pub const fn global(index: GlobalId) -> Self {
        Self::Global(index)
    }

    #[inline]
    pub const fn local(file: FileId, symbol: SymbolId) -> Self {
        Self::Local(file, symbol)
    }
}

/// One GOT entry. Address and TP-offset entries occupy one 8-byte slot; the
/// `tls_index` entries that un-relaxed general/local-dynamic TLS sequences
/// point at occupy two (module id + offset within the module's TLS block).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum GotEntry {
    /// The symbol's address (plain GOTPCREL indirection / GLOB_DAT).
    Addr(GotTarget),
    /// The symbol's TP-relative offset (initial-exec, GOTTPOFF).
    TpOff(GotTarget),
    /// tls_index for general-dynamic __tls_get_addr calls (shared libraries).
    TlsIndex(GotTarget),
    /// tls_index for local-dynamic: module id + offset 0 (one per module).
    TlsLdIndex,
    /// TLSDESC descriptor (resolver fn ptr + argument), lazily resolved by
    /// the loader via an R_X86_64_TLSDESC record (shared libraries).
    TlsDesc(GotTarget),
}

impl GotEntry {
    /// How many bytes this entry occupies, at the target's word size: one
    /// word for an address or a TP offset, two for the pairs.
    pub fn size(self, word: u64) -> u64 {
        match self {
            GotEntry::Addr(_) | GotEntry::TpOff(_) => word,
            GotEntry::TlsIndex(_) | GotEntry::TlsLdIndex | GotEntry::TlsDesc(_) => word * 2,
        }
    }
}

#[derive(Default)]
pub struct GotTable {
    /// Byte offset of each entry within .got.
    pub offsets: FxHashMap<GotEntry, u64>,
    /// Entries with their offsets, in allocation order.
    pub entries: Vec<(GotEntry, u64)>,
    /// Total .got size in bytes.
    pub size: u64,
    /// The target's word size: 4 on i386, 8 elsewhere. A GOT of the wrong
    /// stride is a table the code indexes past.
    pub word: u64,
}

impl GotTable {
    pub fn new(arch: bald_elf::Arch) -> GotTable {
        GotTable {
            word: arch.word_size(),
            ..Default::default()
        }
    }
    pub fn add(&mut self, entry: GotEntry) {
        if let std::collections::hash_map::Entry::Vacant(e) = self.offsets.entry(entry) {
            e.insert(self.size);
            self.entries.push((entry, self.size));
            self.size += entry.size(self.word);
        }
    }
    /// Byte offset of an entry recorded during the scan. Panics on a missing
    /// entry: the scan and apply passes must agree exactly.
    pub fn offset_of(&self, entry: GotEntry) -> u64 {
        self.offsets[&entry]
    }
    /// Per-global byte offset of each global's `Addr` slot, indexed by global
    /// index (`None` where a global has no `Addr` slot). Built once from
    /// the entry list so the apply pass can skip the per-relocation hash lookup
    /// for the common GOTPCREL-slot case.
    pub fn global_addr_offsets(&self, num_globals: usize) -> Option<Vec<Option<GotOffset>>> {
        let mut v = vec![None; num_globals];
        for (entry, off) in &self.entries {
            if let GotEntry::Addr(GotTarget::Global(g)) = entry {
                v[g.index()] = Some(GotOffset::try_new(*off)?);
            }
        }
        Some(v)
    }
}

#[repr(transparent)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GotOffset(std::num::NonZeroU32);

const _: [(); 4] = [(); std::mem::size_of::<Option<GotOffset>>()];

impl GotOffset {
    #[inline]
    fn try_new(offset: u64) -> Option<Self> {
        let encoded = u32::try_from(offset)
            .ok()?
            .checked_add(1)
            .and_then(std::num::NonZeroU32::new)?;
        Some(Self(encoded))
    }

    #[inline]
    pub const fn get(self) -> u32 {
        self.0.get() - 1
    }
}

bald_id::define_u32_id! {
    /// Slot in the IFUNC canonical-address table (`.iplt`/`.igot`).
    pub struct IpltSlotId;
}
bald_id::define_u32_id! {
    /// Slot in the procedure linkage table.
    pub struct PltSlotId;
}

impl IpltSlotId {
    #[inline]
    pub const fn byte_offset(self, entry_size: u64) -> u64 {
        self.get() as u64 * entry_size
    }
}

impl PltSlotId {
    #[inline]
    pub const fn byte_offset(self, entry_size: u64) -> u64 {
        self.get() as u64 * entry_size
    }
}

#[repr(transparent)]
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct DynStringOffset(u32);

impl DynStringOffset {
    /// Construct after the dynamic-string subphase has bounded its final
    /// table size.
    #[inline(always)]
    pub const fn from_usize_unchecked(offset: usize) -> Self {
        debug_assert!(offset <= u32::MAX as usize);
        Self(offset as u32)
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

#[repr(transparent)]
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct CopyRelocationId(u32);

impl CopyRelocationId {
    /// Construct after import classification has bounded its COPY-relocation
    /// collection.
    #[inline(always)]
    pub const fn from_usize_unchecked(index: usize) -> Self {
        debug_assert!(index <= u32::MAX as usize);
        Self(index as u32)
    }

    #[inline]
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

const _: [(); 4] = [(); std::mem::size_of::<DynStringOffset>()];
const _: [(); 4] = [(); std::mem::size_of::<CopyRelocationId>()];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CopyAlias {
    pub name: DynStringOffset,
    pub copy: CopyRelocationId,
    pub sym_type: u8,
    pub size: u64,
}

const _: [(); 24] = [(); std::mem::size_of::<CopyAlias>()];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CopyRelocation {
    pub global: GlobalId,
    pub address: u64,
}

const _: [(); 16] = [(); std::mem::size_of::<CopyRelocation>()];

#[derive(Default)]
pub struct IpltTable {
    pub slots: FxHashMap<GotTarget, IpltSlotId>,
    pub keys: Vec<GotTarget>,
}

/// Synthetic sections that always exist as a pair when a link references an
/// IFUNC. The relocation section is absent when its records are routed into a
/// dynamic relocation table instead.
#[derive(Clone, Copy)]
pub struct IfuncSections {
    pub iplt: OutputSectionId,
    pub igot: OutputSectionId,
    pub rela_iplt: Option<OutputSectionId>,
}

impl IpltTable {
    pub fn try_add(&mut self, key: GotTarget) -> bool {
        if let std::collections::hash_map::Entry::Vacant(e) = self.slots.entry(key) {
            let Some(index) = IpltSlotId::try_from_usize(self.keys.len()) else {
                return false;
            };
            e.insert(index);
            self.keys.push(key);
        }
        true
    }
}

pub const IPLT_ENTRY_SIZE: u64 = 16;
pub const PLT_ENTRY_SIZE: u64 = 16;

/// The output sections that make a regular PLT usable. Keeping them in one
/// value prevents layout from publishing PLT code without its loader slots
/// or relocation records.
#[derive(Clone, Copy, Debug)]
pub struct PltSections {
    pub code: OutputSectionId,
    pub got: OutputSectionId,
    pub relocations: OutputSectionId,
}

/// How a relocation references an imported symbol.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum ImportKind {
    /// Direct code/data reference in an executable: canonical PLT (functions)
    /// or COPY relocation (data).
    Direct,
    /// GOT-mediated reference (GOTPCREL): GLOB_DAT slot.
    Got,
    /// Thread-local (imported __thread): initial-exec GOT slot filled by a
    /// TPOFF64 dynamic relocation.
    Tls,
    /// Call via PLT32 in a shared library: PLT entry + JUMP_SLOT.
    PltCall,
    /// Absolute 64-bit reference to an import in a shared library: a symbolic
    /// R_X86_64_64 dynamic relocation (no PLT/GOT).
    AbsRef,
}

/// Precomputed loader hashes for one non-null dynamic symbol.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DynamicSymbolHash {
    pub elf: u32,
    pub gnu: u32,
}

impl DynamicSymbolHash {
    #[inline]
    pub const fn new(elf: u32, gnu: u32) -> Self {
        Self { elf, gnu }
    }
}

impl From<(u32, u32)> for DynamicSymbolHash {
    #[inline]
    fn from((elf, gnu): (u32, u32)) -> Self {
        Self::new(elf, gnu)
    }
}

const _: [(); 8] = [(); std::mem::size_of::<DynamicSymbolHash>()];

/// One merged 4-byte GNU program property.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct GnuProperty {
    pub kind: u32,
    pub value: u32,
}

impl GnuProperty {
    #[inline]
    pub const fn new(kind: u32, value: u32) -> Self {
        Self { kind, value }
    }
}

const _: [(); 8] = [(); std::mem::size_of::<GnuProperty>()];

/// One AArch64 range-extension veneer and its final branch target.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Veneer {
    pub address: u64,
    pub target: u64,
}

impl Veneer {
    #[inline]
    pub const fn new(address: u64, target: u64) -> Self {
        Self { address, target }
    }
}

const _: [(); 16] = [(); std::mem::size_of::<Veneer>()];

/// One contiguous run of ELF note sections emitted as a PT_NOTE segment.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoteSegment {
    pub offset: u64,
    pub address: u64,
    pub size: u64,
    pub align: u64,
}

impl NoteSegment {
    #[inline]
    pub const fn new(offset: u64, address: u64, size: u64, align: u64) -> Self {
        Self {
            offset,
            address,
            size,
            align,
        }
    }
}

const _: [(); 32] = [(); std::mem::size_of::<NoteSegment>()];

/// Dynamic symbol and loader metadata built before synthetic output sections
/// are assigned. Keeping this phase separate means required section ids do
/// not need placeholder values.
pub struct DynamicMetadata {
    /// Target architecture (PLT encoding, dynamic reloc types).
    pub arch: Arch,
    /// Building a shared library (affects preemption: an import's address is
    /// never baked in as a canonical-PLT/COPY value; it is left to a symbolic
    /// dynamic relocation for pointer equality across the process).
    pub shared: bool,
    /// Exports of this shared library that a loaded definition may interpose
    /// (empty for executables and under -Bsymbolic): references to them stay
    /// loader-mediated exactly like DSO imports.
    pub preemptible: GlobalSet,
    /// gidx per PLT entry, in slot order (entry i sits after PLT0).
    pub plt_syms: Vec<GlobalId>,
    pub plt_map: FxHashMap<GlobalId, PltSlotId>,
    /// gidx whose PLT entry an executable publishes as the symbol's dynamic
    /// value (the canonical-PLT protocol). Only imports whose *address* is
    /// taken qualify: to the loader an undefined symbol carrying a non-zero
    /// value is a definition, so publishing one for an ordinary call hands
    /// every other object in the process this executable's stub.
    pub canonical_plts: GlobalSet,
    /// gidx whose GOT slot holds 0 and gets an R_X86_64_GLOB_DAT.
    pub glob_dat: Vec<GlobalId>,
    /// Symbol and assigned .bss address per R_X86_64_COPY.
    pub copies: Vec<CopyRelocation>,
    /// gidx per exported defined global (shared libraries): DEFINED dynsym
    /// entries at the tail. Empty for executables.
    pub exports: Vec<GlobalId>,
    /// gidx per import needing only a bare UNDEF dynsym entry (target of a
    /// symbolic R_X86_64_64 in a shared library).
    pub abs_imports: Vec<GlobalId>,
    /// gidx per dynsym entry (dynsym index = position + 1).
    pub dynsyms: Vec<GlobalId>,
    /// Sparse (type, size) corrections for undefined dynsyms whose actual
    /// retained provider differs from resolution's first DSO, or whose type
    /// comes only from a retained direct DSO reference.
    pub dynsym_undef_overrides: FxHashMap<GlobalId, (u8, u64)>,
    /// Optional (SysV ELF hash, GNU hash) cache per non-null dynsym entry,
    /// including copy aliases. Large export tables build it while appending
    /// dynstr; ordinary dynamic links leave it empty.
    pub dynsym_hashes: Vec<DynamicSymbolHash>,
    /// Dynsym index by global index. Ordinary links retain the sparse map;
    /// huge export tables use a dense vector to avoid building a second
    /// six-figure hash table.
    pub dynsym_map: DynsymMap,
    pub dynstr: Vec<u8>,
    /// Dynstr offset per entry in `dynsyms`, in the same order.
    pub dynsym_name_offs: Vec<DynStringOffset>,
    /// dynstr offsets of DT_NEEDED sonames.
    pub needed_off: Vec<DynStringOffset>,
    /// Extra dynsym entries for DSO-side aliases of copy-relocated symbols
    /// (same address in the DSO ⇒ same copy in .bss).
    pub copy_aliases: Vec<CopyAlias>,
    /// dynstr offset of DT_SONAME (shared libraries with -soname).
    pub soname_off: Option<DynStringOffset>,
    /// dynstr offset of DT_RUNPATH (-rpath), if any.
    pub runpath_off: Option<DynStringOffset>,
    pub legacy_rpath: bool,
    /// dynstr offsets of DT_AUDIT/DT_DEPAUDIT and of each DT_FILTER /
    /// DT_AUXILIARY: names the loader acts on, in the order given.
    pub audit_off: Option<DynStringOffset>,
    pub depaudit_off: Option<DynStringOffset>,
    pub filter_offs: Vec<DynStringOffset>,
    pub auxiliary_offs: Vec<DynStringOffset>,
    /// .dynsym index of the first exported (hashed) symbol; imports precede it.
    pub gnu_hash_symoffset: DynamicSymbolId,
    /// Number of exported symbols in .gnu.hash (copies + aliases).
    pub gnu_hash_nexports: u32,
    /// Symbol versioning. versym has one u16 per .dynsym entry (incl. null);
    /// verneeds groups needed versions by DSO. Empty when no import carries a
    /// version.
    pub versym: Vec<u16>,
    pub verneeds: Vec<VerNeed>,
    /// Version definitions from --version-script (export side). Includes the
    /// base (filename) version at index 1 when any named version exists.
    pub verdefs: Vec<VerDef>,
}

/// Synthetic output sections and loader flags assigned after dynamic metadata
/// is complete. Required section ids are plain values because this type cannot
/// be constructed before those sections exist.
pub struct DynamicLayout {
    /// DT_FLAGS value (DF_BIND_NOW | DF_SYMBOLIC | DF_STATIC_TLS); 0 = omit.
    pub dt_flags: u64,
    /// DT_FLAGS_1. DF_1_PIE for a main program, DF_1_NOW alongside
    /// DF_BIND_NOW; zero means the tag is not emitted at all.
    pub dt_flags_1: u64,
    /// How many R_*_RELATIVE entries lead `.rela.dyn` (DT_RELACOUNT).
    pub relacount: u64,
    pub interp_sec: Option<OutputSectionId>,
    pub dynsym_sec: OutputSectionId,
    pub dynstr_sec: OutputSectionId,
    pub hash_sec: Option<OutputSectionId>,
    pub gnu_hash_sec: Option<OutputSectionId>,
    pub rela_dyn_sec: Option<OutputSectionId>,
    pub relr_dyn_sec: Option<OutputSectionId>,
    /// `.rel[a].plt`, including the ifunc-only case where no regular PLT is
    /// emitted.
    pub rela_plt_sec: Option<OutputSectionId>,
    pub plt: Option<PltSections>,
    pub dynamic_sec: OutputSectionId,
    /// Init/fini sections for DT_INIT/DT_FINI/DT_INIT_ARRAY/DT_FINI_ARRAY.
    pub init_sec: Option<OutputSectionId>,
    pub fini_sec: Option<OutputSectionId>,
    /// -init/-fini symbol overriding the section address (defined symbols
    /// only; the writer resolves the value from the resolution).
    pub init_name: Option<Vec<u8>>,
    pub fini_name: Option<Vec<u8>>,
    pub init_array_sec: Option<OutputSectionId>,
    pub fini_array_sec: Option<OutputSectionId>,
    pub gnu_version_sec: Option<OutputSectionId>,
    pub gnu_version_r_sec: Option<OutputSectionId>,
    pub gnu_version_d_sec: Option<OutputSectionId>,
    /// Number of Dyn entries in .dynamic (including DT_NULL).
    pub dyn_count: u64,
}

/// Complete dynamic-link layout. Only created once both construction phases
/// have succeeded.
pub struct DynInfo {
    pub metadata: DynamicMetadata,
    pub layout: DynamicLayout,
}

/// Membership set over resolution-global indices.
///
/// Ordinary dynamic links retain sparse sets. Large shared libraries can
/// carry hundreds of thousands of exports or preemptible definitions; a hash
/// table for almost every global is slower and much larger than one dense
/// membership byte. Dense clones share that immutable bitmap.
#[derive(Clone)]
pub enum GlobalSet {
    Sparse(FxHashSet<GlobalId>),
    Dense(std::sync::Arc<[u8]>),
}

impl Default for GlobalSet {
    fn default() -> Self {
        Self::Sparse(FxHashSet::default())
    }
}

impl GlobalSet {
    pub fn from_indices(indices: Vec<GlobalId>, globals: usize) -> Self {
        if !bald_performance_policy::symbols::PRODUCTION.dense_global_set(indices.len()) {
            return Self::Sparse(indices.into_iter().collect());
        }
        let mut flags = vec![0; globals];
        for &index in &indices {
            flags[index.index()] = 1;
        }
        Self::Dense(flags.into())
    }

    pub fn from_slice(indices: &[GlobalId], globals: usize) -> Self {
        if !bald_performance_policy::symbols::PRODUCTION.dense_global_set(indices.len()) {
            return Self::Sparse(indices.iter().copied().collect());
        }
        let mut flags = vec![0; globals];
        for &index in indices {
            flags[index.index()] = 1;
        }
        Self::Dense(flags.into())
    }

    #[inline]
    pub fn contains(&self, index: &GlobalId) -> bool {
        match self {
            Self::Sparse(set) => set.contains(index),
            Self::Dense(flags) => flags[index.index()] != 0,
        }
    }

    pub fn iter(&self) -> Box<dyn Iterator<Item = GlobalId> + '_> {
        match self {
            Self::Sparse(set) => Box::new(set.iter().copied()),
            Self::Dense(flags) => {
                Box::new(flags.iter().enumerate().filter_map(|(index, &member)| {
                    member
                        .ne(&0)
                        .then_some(GlobalId::from_usize_unchecked(index))
                }))
            }
        }
    }
}

pub enum DynsymMap {
    Sparse(FxHashMap<GlobalId, DynamicSymbolId>),
    Dense(Vec<DynamicSymbolId>),
}

impl Default for DynsymMap {
    fn default() -> Self {
        Self::Sparse(FxHashMap::default())
    }
}

impl DynsymMap {
    pub fn reserve(&mut self, additional: usize) {
        if let Self::Sparse(map) = self {
            map.reserve(additional);
        }
    }

    pub fn make_dense(&mut self, globals: usize) {
        *self = Self::Dense(vec![DynamicSymbolId::from_u32(0); globals]);
    }

    pub fn insert(&mut self, global: GlobalId, dynamic: DynamicSymbolId) {
        match self {
            Self::Sparse(map) => {
                map.insert(global, dynamic);
            }
            Self::Dense(map) => map[global.index()] = dynamic,
        }
    }

    #[inline]
    pub fn index(&self, global: GlobalId) -> DynamicSymbolId {
        let value = match self {
            Self::Sparse(map) => map[&global],
            Self::Dense(map) => map[global.index()],
        };
        debug_assert_ne!(value.get(), 0, "global is missing from dynsym");
        value
    }
}

/// One .gnu.version_d (Verdef) record we define for our own exports.
pub struct VerDef {
    /// Assigned version index (1 = base, 2.. = named nodes).
    pub ndx: u16,
    pub flags: u16,
    /// dynstr offset of the version name.
    pub name_off: DynStringOffset,
    /// ELF hash of the version name (vd_hash).
    pub hash: u32,
    /// Parent version's name dynstr offset, if this node inherits one.
    pub parent_name_off: Option<DynStringOffset>,
}

/// One .gnu.version_r (Verneed) entry: a DSO and the versions we need from it.
pub struct VerNeed {
    pub soname_off: DynStringOffset,
    pub auxes: Vec<VersionRequirement>,
}

pub struct VersionRequirement {
    pub hash: u32,
    pub index: u16,
    pub name: DynStringOffset,
}

const _: [(); 12] = [(); std::mem::size_of::<VersionRequirement>()];

impl DynInfo {
    /// PLT entry address for a gidx (entry 0 is PLT0).
    pub fn plt_addr(&self, outsecs: &[OutputSection], gidx: GlobalId) -> Option<u64> {
        let sections = self.layout.plt?;
        let entry = *self.metadata.plt_map.get(&gidx)?;
        let sec = &outsecs[sections.code.index()];
        Some(sec.addr + self.metadata.arch.plt0_size() + entry.byte_offset(PLT_ENTRY_SIZE))
    }
}

/// PT_TLS segment description.
#[derive(Clone, Copy)]
pub struct TlsInfo {
    pub vaddr: u64,
    pub offset: u64,
    pub filesz: u64,
    pub memsz: u64,
    pub align: u64,
}

/// Final static-symbol records gathered while layout already has each input
/// symbol and placement hot. The writer assigns string offsets and scatters
/// these records directly into the output mapping.
pub type SymChunk<'link> = &'link [(Sym, &'link [u8])];

#[derive(Default)]
pub struct SymtabPlan<'link> {
    pub local_chunks: Vec<SymChunk<'link>>,
    pub global_syms: Vec<(Sym, &'link [u8])>,
    /// Patch-support origins, populated only while incremental recording is
    /// active: input indices parallel to local chunks and global records.
    pub local_idxs: Vec<&'link [u32]>,
    pub global_origins: Vec<Option<InputSymbolId>>,
}

/// One output relocation section reserved by `--emit-relocs` before its
/// entries are constructed. Both section identities index
/// `Layout::sections.outsecs`; neither is an ELF section-header index.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutputRelocationPlan {
    pub section: OutputSectionId,
    pub target: OutputSectionId,
    pub count: usize,
}

const _: [(); std::mem::size_of::<(u32, u32, usize)>()] =
    [(); std::mem::size_of::<OutputRelocationPlan>()];

/// A completed `--emit-relocs` output section and the output section its
/// entries describe. Both identities index `Layout::sections.outsecs`.
pub struct OutputRelocationSection {
    pub section: OutputSectionId,
    pub target: OutputSectionId,
    pub entries: Vec<Rela>,
}

pub struct TargetLayout {
    /// Target architecture (drives relocation application and e_machine).
    pub arch: Arch,
    /// Processor-specific ELF header flags to emit (riscv64 float-ABI/RVC).
    pub e_flags: u32,
    /// The output claims the GNU ABI (some input did).
    pub gnu_osabi: bool,
}

pub struct ScriptLayout {
    /// Bytes a linker script contributes directly: its data commands and the
    /// padding its fill pattern covers. Empty for every ordinary link.
    pub script_writes: Vec<ScriptWrite>,
    /// Each MEMORY region a script declared and how much of it the link
    /// spent. For `--print-memory-usage`.
    pub script_regions: Vec<MemoryRegionUsage>,
    /// The program header table a script's PHDRS command declared. When it
    /// is present the writer emits exactly this — the script decided the
    /// segments, their types and their order.
    pub script_phdrs: Option<Vec<Phdr>>,
}

/// A surviving GNU link-warning section. Both slices borrow the link-owned
/// input mapping; the symbol excludes the `.gnu.warning.` prefix.
#[derive(Clone, Copy)]
pub struct LinkWarning<'link> {
    pub symbol: &'link [u8],
    pub text: &'link [u8],
}

pub struct SectionLayout<'link> {
    pub outsecs: Vec<OutputSection>,
    /// Output sections in address order (indices into `outsecs`).
    pub order: Vec<OutputSectionId>,
    /// placements[file][shndx]
    pub placements: Vec<&'link mut [Placement]>,
    /// --icf: sections folded into a representative. Their placements
    /// ALIAS the representative's (symbol values resolve there), so the
    /// copy-job builder must skip them — the representative writes the
    /// bytes once.
    pub icf_folded: rustc_hash::FxHashSet<InputSectionId>,
    /// Fragment maps for SHF_MERGE inputs, indexed by the corresponding
    /// MERGE_SEC placement's otherwise-unused `offset` field.
    pub merge: Vec<FragMap<'link>>,
    /// Input keys parallel to `merge`, for whole-map iteration in the writer.
    pub merge_inputs: Vec<InputSectionId>,
    /// For large SHF_MERGE populations, unique fragments in the exact order
    /// the content shards assigned their output offsets. Each group streams
    /// one contiguous shard of one output section; small links leave this
    /// empty and use the fragment maps directly.
    pub merge_writes: MergeWritePlan<'link>,
    /// Large fragment populations are dominated by merge-section-symbol
    /// relocations, so their apply loop can test the marker before loading a
    /// symbol value that would immediately be overwritten.
    pub many_merge_frags: bool,
    /// Output sections that carry SHF_LINK_ORDER, with the output section
    /// their `sh_link` names.
    pub link_order_targets: Vec<LinkOrderTarget>,
    /// `.gnu.warning.SYM` records discovered while input sections were
    /// already being classified. Diagnostics consume these directly instead
    /// of rescanning every section in every input after layout.
    pub link_warnings: Vec<LinkWarning<'link>>,
}

pub struct SyntheticLayout {
    pub got: GotTable,
    pub got_sec: Option<OutputSectionId>,
    pub got_addr: u64,
    /// The address code means by `_GLOBAL_OFFSET_TABLE_`.
    ///
    /// On i386 that is `.got.plt`, not `.got`: the psABI reserves the first
    /// three words of the table the PLT reads for the loader, and every PIC
    /// stub addresses its slot as an offset from there — so `.got` sits
    /// immediately below it and its entries are reached at NEGATIVE offsets.
    /// Everywhere else it is `.got` itself.
    pub got_base: u64,
    /// Per-global byte offset of each global's `Addr` GOT slot, indexed by
    /// global index. Lets the apply pass resolve
    /// the common GOTPCREL-slot case with a single indexed load instead of
    /// re-hashing a `GotEntry` per relocation.
    pub got_addr_off_global: Vec<Option<GotOffset>>,
    pub eh: EhFrames,
    pub eh_sec: Option<OutputSectionId>,
    pub eh_hdr_sec: Option<OutputSectionId>,
    pub iplt: IpltTable,
    pub iplt_addr: u64,
    pub igot_addr: u64,
    /// Raw resolver addresses, parallel to iplt.keys.
    pub iplt_resolvers: Vec<u64>,
    pub ifunc_sections: Option<IfuncSections>,
    pub tls: Option<TlsInfo>,
    /// x86-64 thread pointer for the executable's TLS block: TP points just
    /// past the (aligned) end of the block; variables sit at negative
    /// offsets. 0 when there is no TLS.
    pub tp_addr: u64,
    /// riscv64's `__global_pointer$`, when the link defines it: the anchor a
    /// gp-relative access is measured from. `None` on every other target,
    /// and on a riscv link where nothing set the register up.
    pub gp_addr: Option<u64>,
}

pub struct DynamicState {
    pub info: Option<DynInfo>,
    /// PT_GNU_RELRO region (0 size if RELRO is off or inapplicable).
    pub relro_addr: u64,
    /// File offset of `relro_addr`. Not derivable from the address: a script
    /// decides both, and only the section it lands in relates them.
    pub relro_offset: u64,
    pub relro_size: u64,
    /// Building a shared library (no PT_INTERP; DT_SONAME; no DF_1_PIE).
    pub shared: bool,
    /// DF_1_PIE should be set: a position-independent *executable*, not a lib.
    pub is_pie_exe: bool,
    /// `--use-android-relr-tags`.
    pub android_relr_tags: bool,
    /// `--no-gnu-unique` clears this.
    pub gnu_unique: bool,
}

pub struct RelocationLayout {
    /// `--emit-relocs`: the relocation sections to write.
    pub emit_relocs: Vec<OutputRelocationSection>,
    /// Per file: (section, relocation index) of every abs64 relocation in
    /// scanned (placed, allocated) sections; the dynamic-relocation
    /// emitters walk this instead of every relocation in the link.
    pub abs64_sites: Vec<Vec<SectionRelocationId>>,
    /// Final per-global relocation classification flags. In particular,
    /// `GF_BASE_REL` incorporates the import/copy/PLT and preemption decisions,
    /// so dynamic counting and emission need one dense load per target.
    pub global_flags: Vec<u8>,
    /// riscv64 relaxation deletions, applied when copying section bytes and
    /// when mapping symbol values / relocation offsets. Empty otherwise.
    pub deletions: Deletions,
    /// AArch64 range-extension thunks.
    pub veneers: Vec<Veneer>,
    /// Redirect map for out-of-range branches: branch-site address → veneer.
    pub veneer_route: FxHashMap<u64, u64>,
}

pub struct ImageLayout {
    pub segments: Vec<Segment>,
    /// Image base address (0 for PIE).
    pub base: u64,
    /// Loadable-segment alignment (-z max-page-size; default PAGE).
    pub page: u64,
    pub pie: bool,
    /// End of segment data in the file (section header table goes after).
    pub file_data_end: u64,
    pub phnum: u64,
    /// Unused PT_NULL entries reserved at the end of the program-header table.
    pub spare_program_headers: u64,
    pub entry_addr: u64,
    /// Whether the output requests an executable stack (PT_GNU_STACK PF_X).
    pub stack_exec: bool,
    /// PT_NOTE segments: one per compatible run of allocated note sections.
    pub note_segs: Vec<NoteSegment>,
    /// -z nosectionheader: the output carries no section header table.
    pub no_section_headers: bool,
    /// `-z stack-size=N`: PT_GNU_STACK's p_memsz.
    pub stack_size: u64,
    /// p_align for LOAD segments; 1 under `-N`/`-n`.
    pub load_align: u64,
}

pub struct SymbolLayout<'link> {
    /// Fully resolved symbol values for every file: values[file][sym_idx].
    pub values: Vec<&'link [SymbolValue]>,
    /// Static output symbols fused into the final value-assignment scans.
    pub symtab: SymtabPlan<'link>,
    /// merge_sym[file][sym_idx]: the symbol is a section symbol pointing into a
    /// SHF_MERGE output section, so the apply pass must remap S+A through the
    /// fragment table. Precomputed to keep that per-relocation test to one load.
    pub merge_sym: Vec<&'link [bool]>,
}

/// A synthetic metadata section and the payload reserved for it. Keeping the
/// two in one value makes it impossible for phase transitions to retain one
/// without the other.
pub struct MetadataSection<T> {
    pub section: OutputSectionId,
    pub value: T,
}

impl<T> MetadataSection<T> {
    #[inline]
    pub const fn new(section: OutputSectionId, value: T) -> Self {
        Self { section, value }
    }
}

/// Metadata fixed during binning and moved unchanged through later layout
/// phases. `None` means both the synthetic section and its payload are absent.
pub struct MetadataLayout {
    /// Build-ID note and the descriptor to write into it (kind + length).
    pub build_id: Option<MetadataSection<bald_args_elf::BuildId>>,
    /// `.note.package` and the distribution JSON it carries.
    pub package: Option<MetadataSection<String>>,
    /// `.note.android.memtag` and the descriptor the loader reads.
    pub memtag: Option<MetadataSection<u32>>,
    /// Merged `.note.gnu.property` and its `(pr_type, value)` contents.
    pub gnu_property: Option<MetadataSection<Vec<GnuProperty>>>,
    /// Merged RISC-V file attributes and their synthetic output section.
    pub riscv_attributes: Option<MetadataSection<Vec<u8>>>,
}

#[cfg(test)]
mod metadata_layout_tests {
    use super::*;

    #[allow(dead_code)]
    struct SplitMetadataLayout {
        build_id_sec: Option<OutputSectionId>,
        package_note_sec: Option<OutputSectionId>,
        memtag_note_sec: Option<OutputSectionId>,
        memtag_bits: u32,
        package_metadata: Option<String>,
        build_id: Option<bald_args_elf::BuildId>,
        gnu_property_sec: Option<OutputSectionId>,
        gnu_properties: Vec<GnuProperty>,
        riscv_attributes_sec: Option<OutputSectionId>,
        riscv_attributes: Option<Vec<u8>>,
    }

    #[test]
    fn paired_metadata_does_not_expand_phase_state() {
        assert!(
            std::mem::size_of::<MetadataLayout>() <= std::mem::size_of::<SplitMetadataLayout>()
        );
    }
}

pub struct Layout<'link> {
    pub target: TargetLayout,
    pub script: ScriptLayout,
    pub sections: SectionLayout<'link>,
    pub synthetic: SyntheticLayout,
    pub dynamic: DynamicState,
    pub relocations: RelocationLayout,
    pub image: ImageLayout,
    pub symbols: SymbolLayout<'link>,
    pub metadata: MetadataLayout,
}

/// Length of the build-id descriptor in bytes (160-bit, like GNU ld's sha1).
pub const BUILD_ID_LEN: usize = 20;

#[cfg(test)]
mod placement_target_tests {
    use super::*;

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn grouping_adds_at_most_two_words_to_the_flat_layout() {
        // The predecessor's 71 flat fields occupied 2,040 bytes. Link-warning
        // collection later added one Vec to both the logical flat layout and
        // SectionLayout; spell that addition out so this guard measures only
        // the padding introduced by grouping, not subsequent phase state.
        const ORIGINAL_FLAT_LAYOUT_SIZE: usize = 2_040;
        const FLAT_LAYOUT_SIZE: usize =
            ORIGINAL_FLAT_LAYOUT_SIZE + std::mem::size_of::<Vec<LinkWarning<'static>>>();
        assert!(
            std::mem::size_of::<Layout<'static>>()
                <= FLAT_LAYOUT_SIZE + 2 * std::mem::size_of::<usize>()
        );
    }

    #[test]
    fn only_real_targets_expose_output_section_ids() {
        let section = OutputSectionId::from_u32(17);
        let target = PlacementTarget::from(section);

        assert_eq!(target.output_section(), Some(section));
        assert_eq!(target.output_index(), 17);
        assert_eq!(DROPPED.output_section(), None);
        assert_eq!(EH_FRAME_SEC.output_section(), None);
        assert_eq!(MERGE_SEC.output_section(), None);
    }

    #[test]
    fn dynamic_stub_slots_keep_distinct_zero_cost_identities() {
        let plt = PltSlotId::from_u32(3);
        let iplt = IpltSlotId::from_u32(5);

        assert_eq!(plt.byte_offset(PLT_ENTRY_SIZE), 48);
        assert_eq!(iplt.byte_offset(IPLT_ENTRY_SIZE), 80);
        assert_eq!(std::mem::size_of::<PltSlotId>(), 4);
        assert_eq!(std::mem::size_of::<IpltSlotId>(), 4);
    }

    #[test]
    fn dynamic_stub_ids_reject_unrepresentable_values() {
        let overflow = u32::MAX as usize + 1;

        assert!(PltSlotId::try_from_usize(overflow).is_none());
        assert!(IpltSlotId::try_from_usize(overflow).is_none());
    }

    #[test]
    fn global_got_offsets_report_niche_encoding_overflow() {
        let mut got = GotTable::new(bald_elf::Arch::X86_64);
        got.entries.push((
            GotEntry::Addr(GotTarget::Global(GlobalId::from_u32(0))),
            u32::MAX as u64,
        ));

        assert!(got.global_addr_offsets(1).is_none());
    }
}
