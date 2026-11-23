use bald_elf_types::{PF_W, PF_X};
use bald_input_types::InputSectionId;
use bald_layout_merge_types::{MergeMapId, OutputSectionId};
use rustc_hash::FxHashMap;

pub mod legacy;

pub const BASE_ADDR: u64 = 0x40_0000;
/// aarch64 variant-1 TLS reserves a two-word thread control block between
/// the thread pointer and the first static TLS block.
pub const TCB_SIZE_AARCH64: u64 = 16;
pub const EHDR_SIZE: u64 = 64;
const PHDR_SIZE: u64 = 56;
const SHDR_SIZE: u64 = 64;

/// The same three, and the symbol entry, at the width the target writes.
///
/// bald lays out and computes in 64 bits whatever the target is; these are
/// the sizes of what actually reaches the file, which is where the two
/// classes differ. Keeping them as functions of the architecture — rather
/// than a second set of constants — means a 32-bit link cannot silently use
/// a 64-bit size somewhere the compiler would not notice.
pub const fn ehdr_size(arch: bald_elf_types::Arch) -> u64 {
    if arch.is_32bit() { 52 } else { EHDR_SIZE }
}
pub const fn phdr_size(arch: bald_elf_types::Arch) -> u64 {
    if arch.is_32bit() { 32 } else { PHDR_SIZE }
}
pub const fn shdr_size(arch: bald_elf_types::Arch) -> u64 {
    if arch.is_32bit() { 40 } else { SHDR_SIZE }
}
pub const fn sym_size(arch: bald_elf_types::Arch) -> u64 {
    if arch.is_32bit() { 16 } else { 24 }
}

/// The `st_shndx` of a symbol in the section with header index `index`,
/// paired with what its `.symtab_shndx` entry holds: the index itself, or
/// `SHN_XINDEX` and the index for one past `SHN_LORESERVE`, whose values
/// are reserved. A static symbol record carries the pair as its `st_shndx`
/// and, until the table is written and names it, its `st_name`; `.dynsym`
/// has no such table and takes `SHN_XINDEX` alone, as lld writes it.
/// Zero means the defined symbol's output section has no remaining header
/// or allocated neighbor. Preserve its value as absolute, never undefined.
#[inline]
pub fn symbol_section(index: u32) -> (u16, u32) {
    match u16::try_from(index) {
        Ok(shndx) if shndx < bald_elf_types::SHN_LORESERVE => {
            (if shndx == 0 { bald_elf_types::SHN_ABS } else { shndx }, index)
        }
        _ => (bald_elf_types::SHN_XINDEX, index),
    }
}

/// Either a real output section or a non-output placement state.
///
/// A transparent wrapper keeps `Placement` ABI- and cache-identical while
/// preventing its sentinels from being passed as arbitrary section indices.
/// Output sections are stored complemented so that `DROPPED` is all-zero:
/// per-file placement tables then start as untouched zero pages, and only
/// the sections a file actually places fault memory in.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PlacementTarget(u32);

impl PlacementTarget {
    const DROPPED: Self = Self(0);
    const EH_FRAME: Self = Self(1);
    const MERGE: Self = Self(2);

    /// Number of output-section IDs representable without colliding with a
    /// placement-state tag.
    pub const OUTPUT_SECTION_CAPACITY: u64 = (u32::MAX - Self::MERGE.0) as u64;

    #[inline]
    const fn output(section: OutputSectionId) -> Self {
        Self(!section.get())
    }

    #[inline]
    pub const fn output_section(self) -> Option<OutputSectionId> {
        if self.0 > Self::MERGE.0 { Some(OutputSectionId::from_u32(!self.0)) } else { None }
    }

    /// Index a table whose preceding control flow established that this is a
    /// real output section. The assertion is free in release builds.
    #[inline]
    pub fn output_index(self) -> usize {
        debug_assert!(self.output_section().is_some());
        !self.0 as usize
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

/// Packed to 12 bytes: per-section placement tables span every input
/// section, so the 4 bytes of padding after `out_sec` were a quarter of
/// their pages. x86-64 and aarch64 load the unaligned `offset` at full speed.
#[derive(Clone, Copy)]
#[repr(C, packed(4))]
pub struct Placement {
    /// A real `Layout::sections.outsecs` index or a typed non-output state.
    pub out_sec: PlacementTarget,
    /// Byte offset within the output section.
    pub offset: u64,
}

// SAFETY: all-zero bytes are `DROPPED` at offset 0, a valid placement; the
// padding after `out_sec` carries no meaning.
unsafe impl bytemuck::Zeroable for Placement {}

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

/// A section's deletions: sorted `(start offset, byte count)` ranges, plus a
/// prefix sum `cum` where `cum[k]` is the total bytes deleted by `dels[..k]`.
/// The prefix sum lets `remap` binary-search instead of scanning every deletion
/// on every relocation (a large relaxed section has thousands of both).
/// Deletion ranges are immutable so the cached prefix sums stay in sync.
///
/// ```compile_fail
/// use bald_layout_placement::SectionDels;
/// let mut deletions = SectionDels::new(vec![(0, 2)]);
/// deletions.dels.clear();
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct SectionDels {
    dels: Vec<(u32, u32)>,
    /// Input offsets of the low-part instructions whose high part was
    /// deleted, each with the base register it now reads from: `gp` (x3) for
    /// a small-data access, `tp` (x4) for a thread-local one. Sorted by
    /// offset. Empty unless riscv64 relaxation rewrote such an access.
    rebase: Vec<(u32, u8)>,
    cum: Vec<u32>,
}

impl SectionDels {
    pub fn register_rebases(&self) -> &[(u32, u8)] {
        &self.rebase
    }

    /// Remap a relocation stream without searching the same deletion ranges
    /// repeatedly. Backward offsets retain the random-access mapping semantics.
    pub fn remapper(&self) -> SectionRemapper<'_> {
        SectionRemapper { section: self, next: 0, removed: 0, previous: 0, rebase_next: 0 }
    }

    pub fn new(dels: Vec<(u32, u32)>) -> Self {
        Self::with_rebase(dels, Vec::new())
    }

    /// Panics on unsorted, overlapping, or overflowing deletion ranges.
    pub fn with_rebase(dels: Vec<(u32, u32)>, rebase: Vec<(u32, u8)>) -> Self {
        Self::try_with_rebase(dels, rebase).expect("invalid relaxation deletion ranges")
    }

    /// Reject invalid ranges while constructing their prefix sums in one pass.
    pub fn try_with_rebase(dels: Vec<(u32, u32)>, rebase: Vec<(u32, u8)>) -> Option<Self> {
        let mut cum = Vec::with_capacity(dels.len() + 1);
        let mut acc = 0u32;
        cum.push(0);
        let mut end = 0;
        for &(start, count) in &dels {
            if start < end {
                return None;
            }
            end = start.checked_add(count)?;
            // Disjoint ranges start at or above the preceding end, so
            // their accumulated length cannot exceed this checked end.
            acc += count;
            cum.push(acc);
        }
        Some(SectionDels { dels, rebase, cum })
    }

    /// Whether a deletion begins exactly at `off` — i.e. whether the
    /// instruction that was there is gone.
    #[inline]
    pub fn deleted_at(&self, off: u64) -> bool {
        self.dels.binary_search_by_key(&(off as u32), |&(o, _)| o).is_ok()
    }

    /// Whether relaxation left this relocation site with nothing an emitted
    /// record could describe: the instruction was deleted, or it now reads
    /// from `gp`/`tp` and no relocation type spells that. GNU ld writes
    /// R_RISCV_NONE over such records; bald leaves them out, so every record
    /// it emits describes the image.
    #[inline]
    pub fn erased(&self, off: u64) -> bool {
        let index = self.dels.partition_point(|&(start, _)| u64::from(start) <= off);
        (index > 0 && {
            let (start, size) = self.dels[index - 1];
            off < u64::from(start) + u64::from(size)
        }) || self.rebased(off).is_some()
    }

    /// Whether `--emit-relocs` keeps the record at `off`: one `erased` does
    /// not describe, except a riscv64 `%tprel_lo` rebased onto `tp` (x4).
    /// Its immediate is still `%tprel_lo` of the symbol, so the record
    /// describes the rewritten access exactly; GNU ld writes it as its
    /// internal TPREL_I/TPREL_S, lld as the TPREL_LO12 it was.
    #[inline]
    pub fn emits_record(&self, off: u64) -> bool {
        !self.erased(off) || self.rebased(off) == Some(4)
    }

    /// The base register the low part at input offset `off` now reads from,
    /// if relaxation rebased it.
    #[inline]
    pub fn rebased(&self, off: u64) -> Option<u8> {
        if self.rebase.is_empty() {
            return None;
        }
        self.rebase.binary_search_by_key(&(off as u32), |&(o, _)| o).ok().map(|i| self.rebase[i].1)
    }

    /// A padding boundary inside removed code collapses to the deletion's
    /// start, so both ends of an overlapping ALIGN range remain monotonic.
    pub fn remap_boundary(&self, off: u64) -> u64 {
        let k = self.dels.partition_point(|&(start, _)| u64::from(start) <= off);
        if k > 0 {
            let (start, count) = self.dels[k - 1];
            if off < u64::from(start) + u64::from(count) {
                return u64::from(start) - u64::from(self.cum[k - 1]);
            }
        }
        off - u64::from(self.cum[k])
    }

    /// Output offset of the input byte at `off` within this section. Binary
    /// searches the deletions ending at/before `off` and reads the prefix sum.
    /// Use this in a per-relocation loop after resolving the section once, to
    /// avoid repeating the `(file, shndx)` map lookup that `Deletions::remap`
    /// does on every call.
    #[inline]
    pub fn remap(&self, off: u64) -> u64 {
        let k = self.dels.partition_point(|&(o, c)| o as u64 + c as u64 <= off);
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
        let deleted = self.section.dels.get(self.next).is_some_and(|&(start, _)| start == off)
            || self.next.checked_sub(1).and_then(|i| self.section.dels.get(i)).is_some_and(|&(start, _)| start == off);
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
        while self.section.rebase.get(self.rebase_next).is_some_and(|&(start, _)| start < off) {
            self.rebase_next += 1;
        }
        let base = self.section.rebase.get(self.rebase_next).filter(|&&(start, _)| start == off).map(|&(_, base)| base);
        (mapped, deleted, base)
    }

    #[inline]
    pub fn remap(&mut self, off: u64) -> u64 {
        if off < self.previous {
            self.rebase_next = self.section.rebase.partition_point(|&(start, _)| (start as u64) < off);
            self.next = self.section.dels.partition_point(|&(o, c)| o as u64 + c as u64 <= off);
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

/// --icf: give every folded section its representative's placement, so
/// address assignment, symbol values and the symbol-table writers need no
/// fold awareness. Large links fold hundreds of thousands of sections, and
/// each layout pass repeats this, so big fold lists run in parallel.
pub fn apply_folds(placements: &mut [&mut [Placement]], folds: &[bald_input_types::SectionFold]) {
    use rayon::prelude::*;
    if folds.len() < 1 << 14 {
        for fold in folds {
            let (removed, representative) = (fold.removed(), fold.representative());
            let rep = placements[representative.file().index()][representative.section().index()];
            placements[removed.file().index()][removed.section().index()] = rep;
        }
        return;
    }
    let files: Vec<bald_parallel_write::SharedMut<'_, Placement>> =
        placements.iter_mut().map(|file| bald_parallel_write::SharedMut::new(file)).collect();
    folds.par_iter().for_each(|fold| {
        let (removed, representative) = (fold.removed(), fold.representative());
        let (rep_file, rep_section) = (representative.file().index(), representative.section().index());
        let (file, section) = (removed.file().index(), removed.section().index());
        assert!(rep_section < files[rep_file].len() && section < files[file].len());
        // SAFETY: in bounds (checked above). Each fold removes a distinct
        // section and representatives are never themselves folded, so every
        // write owns its slot and no read aliases a write.
        unsafe {
            let rep = files[rep_file].as_mut_ptr().add(rep_section).read();
            files[file].write(section, rep);
        }
    });
}

#[cfg(test)]
mod section_remapper_tests {
    use super::*;

    #[test]
    fn padding_boundaries_collapse_deleted_interiors_monotonically() {
        let section = SectionDels::new(vec![(0, 4), (20, 4), (28, 6)]);
        assert_eq!(section.remap_boundary(22), 16);
        assert_eq!(section.remap_boundary(24), 16);
        assert_eq!(section.remap_boundary(30), 20);
        let offsets: Vec<_> = (0..40).map(|at| section.remap_boundary(at)).collect();
        assert!(offsets.windows(2).all(|pair| pair[0] <= pair[1]));
        assert_eq!(section.remap_boundary(40), 26);
    }

    #[test]
    fn checked_deletions_refuse_overlap_and_overflow() {
        for ranges in [vec![(4, 4), (6, 2)], vec![(8, 2), (4, 2)], vec![(u32::MAX, 1)]] {
            assert!(SectionDels::try_with_rebase(ranges, vec![]).is_none());
        }
        let section = SectionDels::try_with_rebase(vec![(4, 4), (8, 2)], vec![]).unwrap();
        assert_eq!(section.remap(12), 6);
    }

    #[test]
    fn streaming_offsets_match_random_access_at_boundaries_and_backtracks() {
        for ranges in [vec![], vec![(4, 4)], vec![(0, 2), (4, 4), (8, 4), (20, 0), (24, 8)]] {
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
                    assert_eq!(cursor.remap_deleted(off), (section.remap(off), section.deleted_at(off)));
                    assert_eq!(
                        cursor.relocation(off),
                        (section.remap(off), section.deleted_at(off), section.rebased(off)),
                        "offset {off}"
                    );
                }
            }
        }
    }
}

/// Instruction relaxation removes bytes from sections (a RISC-V
/// `auipc+jalr` call collapses to `jal`, a `lui+addi` pair to a
/// gp-relative `addi`, and R_RISCV_ALIGN padding shrinks to the minimum).
/// This records, per input section, the byte ranges deleted — sorted, non
/// overlapping — so every symbol value, relocation offset, and copied byte
/// downstream maps through the same view. Empty for every non-relaxed
/// section, where all maps are the identity. x86-64 basic-block relaxation
/// uses the same ranges for deleted tail jumps.
#[derive(Default, Clone, PartialEq, Eq)]
pub struct Deletions {
    map: FxHashMap<InputSectionId, SectionDels>,
}

impl Deletions {
    /// Length of an input range after instruction deletion.
    #[inline]
    pub fn remap_size(&self, section: InputSectionId, start: u64, size: u64) -> u64 {
        // Both ends remap to one offset: relaxation labels, tens of thousands
        // in a static glibc link, skip the two lookups.
        if size == 0 {
            return 0;
        }
        let Some(end) = start.checked_add(size) else {
            return size;
        };
        self.remap(section, end).saturating_sub(self.remap(section, start))
    }

    /// Remap a section-symbol reference, keeping the relocation's PC bias.
    #[inline]
    pub fn remap_addend(&self, section: InputSectionId, base: u64, addend: i64, bias: i64) -> i64 {
        if self.is_empty() {
            return addend;
        }
        let Some(offset) = addend.checked_add(bias).and_then(|a| base.checked_add_signed(a)) else {
            return addend;
        };
        self.remap(section, offset).wrapping_sub(self.remap(section, base)).wrapping_sub(bias as u64) as i64
    }

    pub fn insert(&mut self, section: InputSectionId, deletions: SectionDels) {
        self.map.insert(section, deletions);
    }

    /// A plan from per-file lists of section deletions, in one sized table.
    pub fn from_files(files: Vec<Vec<(InputSectionId, SectionDels)>>) -> Self {
        let mut map = FxHashMap::default();
        map.reserve(files.iter().map(Vec::len).sum());
        map.extend(files.into_iter().flatten());
        Self { map }
    }

    /// Output offset of an input byte at `off`: subtract every deletion that
    /// ends at or before it. Bytes inside a deleted range never survive to be
    /// referenced (deletions cover only removed instruction tails). Deletions
    /// are sorted and non-overlapping, so `o + c` is monotonic — binary-search
    /// the count of deletions ending at/before `off` and read the prefix sum.
    /// Inline: on every non-relaxed link this is one load and a branch, and
    /// it runs once per section symbol in layout.
    #[inline(always)]
    pub fn remap(&self, section: InputSectionId, off: u64) -> u64 {
        // No relaxation: identity, no map lookup.
        if self.map.is_empty() {
            return off;
        }
        // Section symbols and function-per-section definitions usually name
        // offset zero. Deletions cannot move that boundary, so even a relaxed
        // link can answer without looking up the section's deletion table.
        if off == 0 {
            return 0;
        }
        self.remap_populated(section, off)
    }
    #[inline(never)]
    fn remap_populated(&self, section: InputSectionId, off: u64) -> u64 {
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
    /// A section's deleted `(input offset, length)` ranges, sorted; empty
    /// when it has none.
    #[inline]
    pub fn ranges(&self, section: InputSectionId) -> &[(u32, u32)] {
        self.map.get(&section).map_or(&[], |section| section.dels.as_slice())
    }
    /// Total bytes removed from a section (its output size shrinks by this).
    pub fn total(&self, section: InputSectionId) -> u64 {
        if self.map.is_empty() {
            return 0;
        }
        self.map.get(&section).map(|sd| *sd.cum.last().unwrap_or(&0) as u64).unwrap_or(0)
    }
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
    /// Whether the plan removes bytes, rather than only rewriting registers.
    pub fn changes_size(&self) -> bool {
        self.map.values().any(|sd| sd.cum.last().is_some_and(|&n| n != 0))
    }
    /// Whether a deletion begins exactly at `off` — used to tell whether a
    /// call's `jalr` was removed (i.e. the call relaxed to `jal`).
    pub fn deleted_at(&self, section: InputSectionId, off: u64) -> bool {
        self.map.get(&section).is_some_and(|sd| sd.deleted_at(off))
    }
    /// A section's relaxed byte image: `input` with every deleted range
    /// removed. Returns `input` unchanged (borrowed) when nothing is deleted.
    /// Inline so the per-copy-job call collapses to the `is_empty` test on
    /// every non-relaxed (x86-64/aarch64) link.
    #[inline]
    pub fn relaxed<'a>(&self, section: InputSectionId, input: &'a [u8]) -> std::borrow::Cow<'a, [u8]> {
        if self.map.is_empty() {
            return std::borrow::Cow::Borrowed(input);
        }
        let Some(sd) = self.map.get(&section) else {
            return std::borrow::Cow::Borrowed(input);
        };
        if sd.dels.is_empty() {
            return std::borrow::Cow::Borrowed(input);
        }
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

/// Where a script's LOAD segments end besides ld's page and address rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SegmentRules {
    /// Code gets LOAD segments of its own (`-z separate-code`).
    pub separate_code: bool,
    /// Run as ld.lld: a segment also ends where a section's permissions are
    /// incompatible with its first section's.
    pub lld: Option<LldSegments>,
    /// `-N`/`-n` or neither, which segment rules are about pages at all.
    pub paging: Paging,
}

/// Whether the image is demand paged (`-N`/`-n` say not).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Paging {
    Demand,
    /// `-n`: GNU ld ends a segment only for a load-address break, a skipped
    /// page or loaded bytes after NOBITS ones; lld only for a load-address
    /// break or a permission change.
    NMagic,
    /// `-N`: as `-n`, but lld makes every section RWX, so permissions end
    /// no segment either.
    OMagic,
}

impl Paging {
    /// The paging `-n` (`nmagic`) and `-N` (`omagic`) ask for.
    pub fn of(nmagic: bool, omagic: bool) -> Self {
        match (nmagic, omagic) {
            (_, true) => Self::OMagic,
            (true, false) => Self::NMagic,
            (false, false) => Self::Demand,
        }
    }
}

impl SegmentRules {
    /// GNU ld's rules: no segment ends for permissions alone.
    pub fn gnu(separate_code: bool) -> Self {
        Self { separate_code, lld: None, paging: Paging::Demand }
    }
}

/// ld.lld's permission and RELRO rules for segments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LldSegments {
    pub xosegment: bool,
    /// `--rosegment` (the default): read-only data does not share code's
    /// segment. `--no-rosegment` lets a read-only section join an
    /// executable one, and the reverse.
    pub rosegment: bool,
    /// lld's `-z relro` for a script without `PHDRS`, as `Some(-z now)`: the
    /// RELRO sections (lld's `isRelroSection`, `.relro_padding` after a
    /// `DATA_SEGMENT_RELRO_END`) make the PT_GNU_RELRO, and the first section
    /// after them starts a LOAD.
    pub relro: Option<bool>,
}

impl LldSegments {
    /// The rule when run as ld.lld (`lld`), else none; `relro` as
    /// [`Self::relro`].
    pub fn when(lld: bool, rosegment: bool, relro: Option<bool>) -> Option<Self> {
        lld.then_some(Self { rosegment, relro, xosegment: true })
    }

    /// Control whether execute-only sections require their own LOAD.
    pub fn with_xosegment(self, _enabled: bool) -> Self {
        self
    }
    /// Whether the next permissions require a new LOAD.
    pub fn breaks(self, lead: u32, next: u32) -> bool {
        let mut incompatible = lead ^ next;
        if next & PF_W == 0 && !self.rosegment && (!self.xosegment || lead != PF_X && next != PF_X) {
            incompatible &= !PF_X;
        }
        if next & PF_W == 0 && !self.xosegment {
            incompatible &= !bald_elf_types::PF_R;
        }
        incompatible != 0
    }
}

pub struct Segment {
    pub flags: u32,
    /// Range of the layout’s section order covered by this segment.
    pub first: usize,
    pub last: usize,
    pub vaddr: u64,
    /// p_paddr: the load address of the segment's first section. Equal to
    /// `vaddr` unless a script's `AT` moved it.
    pub paddr: u64,
    pub offset: u64,
    pub filesz: u64,
    pub memsz: u64,
    /// Natural alignment kept by placement; final assembly applies the page
    /// policy separately. Zero uses the final advertised page alignment.
    pub align: u64,
}

/// The LOAD that maps the program-header table (file bytes `ehdr_len` up
/// to `table_end`, past the ELF header), if any: a script can leave the
/// headers out of every LOAD.
pub fn header_segment(segments: &[Segment], ehdr_len: u64, table_end: u64) -> Option<&Segment> {
    segments.iter().find(|seg| seg.offset <= ehdr_len && table_end <= seg.offset.saturating_add(seg.filesz))
}

#[cfg(test)]
mod deletion_length_tests {
    use super::*;

    #[test]
    fn register_rewrites_do_not_change_layout() {
        let id = InputSectionId::from_usize_unchecked(0, 1);
        let mut deletions = Deletions::default();
        assert!(!deletions.changes_size());
        deletions.insert(id, SectionDels::with_rebase(vec![], vec![(0, 1)]));
        assert!(!deletions.is_empty());
        assert!(!deletions.changes_size());
        assert!(matches!(deletions.relaxed(id, &[0; 8]), std::borrow::Cow::Borrowed(_)));
        deletions.insert(id, SectionDels::new(vec![(4, 4)]));
        assert!(deletions.changes_size());
    }

    #[test]
    fn totals_match_materialized_lengths() {
        let id = InputSectionId::from_usize_unchecked(0, 1);
        let bytes = [0; 32];
        for ranges in [vec![], vec![(0, 32)], vec![(0, 2), (4, 0), (8, 4), (30, 2)]] {
            let mut deletions = Deletions::default();
            deletions.insert(id, SectionDels::new(ranges));
            assert_eq!(deletions.relaxed(id, &bytes).len(), 32 - deletions.total(id) as usize);
        }
    }

    #[test]
    fn rejects_invalid_ranges_before_publishing_totals() {
        for ranges in [vec![(4, 4), (6, 2)], vec![(8, 1), (4, 1)], vec![(u32::MAX, 1)]] {
            assert!(std::panic::catch_unwind(|| SectionDels::new(ranges)).is_err());
        }
    }
}

/// The sections of one input that may hold an output placement, in index
/// order: its placement candidates, or every section when it has none.
#[derive(Clone)]
pub enum Candidates<'a> {
    All(std::ops::Range<usize>),
    Listed(std::slice::Iter<'a, u32>),
}

impl<'a> Candidates<'a> {
    /// `listed` holds `shndx << 8 | class` words (see
    /// `bald_layout_bin_types::Bin::placement_candidates`).
    pub fn new(listed: Option<&'a [u32]>, sections: usize) -> Self {
        listed.map_or(Self::All(0..sections), |words| Self::Listed(words.iter()))
    }
}

impl Iterator for Candidates<'_> {
    type Item = usize;
    #[inline]
    fn next(&mut self) -> Option<usize> {
        match self {
            Self::All(range) => range.next(),
            Self::Listed(words) => words.next().map(|&word| (word >> 8) as usize),
        }
    }
}

/// Whether every placement outside `candidates` stays without an output
/// section, as the candidate lists promise (checked in debug builds).
pub fn candidates_cover(placements: &[Placement], candidates: Option<&[u32]>) -> bool {
    let Some(words) = candidates else {
        return true;
    };
    let mut listed = words.iter().map(|&word| (word >> 8) as usize).peekable();
    placements.iter().enumerate().all(|(index, placement)| {
        if listed.peek() == Some(&index) {
            listed.next();
            return true;
        }
        placement.out_sec.output_section().is_none()
    })
}
