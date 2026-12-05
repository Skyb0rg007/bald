mod debug;
pub mod script_frames;
use bald_gc_pre::GcPre;
use bald_resolve_types::{Definition, GcParents};
pub mod report;
use bald_input_types::{FileId, FileRef, InputSectionId, SectionId};
use rayon::prelude::*;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
/// Resolve a global definition to its input section for GC edges.
#[inline]
pub fn definition_section(files: &[FileRef], def: Definition) -> Option<InputSectionId> {
    let Definition::Section(r) = def else {
        return None;
    };
    files[r.file.index()].sym_real_section(r.sym.index()).map(|section| InputSectionId::new(r.file, section))
}

/// A COMDAT group lives or dies as a unit, as in GNU ld and lld: each
/// member's slot names the next member, round the group, so marking one
/// marks them all. Empty for a file without groups; `u32::MAX` outside one.
#[inline]
pub fn group_ring(obj: &FileRef) -> Vec<u32> {
    if obj.comdat_groups.is_empty() {
        return Vec::new();
    }
    let mut next = vec![u32::MAX; obj.sections.len()];
    for group in obj.comdat_groups {
        let members = group.members;
        for (index, member) in members.iter().enumerate() {
            if let Some(slot) = next.get_mut(member.index()) {
                *slot = members[(index + 1) % members.len()].get();
            }
        }
    }
    next
}

/// Flat per-section liveness bitmap with atomic test-and-set marking, so
/// the fixpoint can fan a wide frontier across the worker pool. The final
/// live SET is traversal-order independent (marking is monotone), so any
/// interleaving yields the same answer as the serial chase.
///
/// BIT-packed, not byte-packed: the mark is the drain's hottest operation
/// and its access pattern is random, so the working set's size decides
/// how often it stalls — half a million sections is 500KB of AtomicBool
/// bytes (cache-hostile) but ~60KB of bits (L2-resident).
pub struct Live {
    base: Vec<u32>,
    bits: Vec<AtomicU64>,
    /// What first marked each section (`bald_resolve_types::GcParents`),
    /// for a link that records it; empty otherwise.
    parents: Vec<AtomicU32>,
}

impl Live {
    fn new(files: &[FileRef]) -> Self {
        Self::recording(files, false)
    }
    /// As [`Self::new`]; with `record`, each section's first marker is kept:
    /// an `--incremental` link tells from them which objects keep a table's
    /// members alive.
    pub fn recording(files: &[FileRef], record: bool) -> Self {
        let mut base = Vec::with_capacity(files.len() + 1);
        let mut acc = 0u32;
        for f in files {
            base.push(acc);
            acc += f.sections.len() as u32;
        }
        base.push(acc);
        let mut bits = Vec::with_capacity(acc as usize / 64 + 1);
        bits.resize_with(acc as usize / 64 + 1, || AtomicU64::new(0));
        // Section numbers past `GcParents::FILE` could not be told from files.
        let record = record && acc < GcParents::FILE - GcParents::SECTION;
        let mut parents = Vec::new();
        parents.resize_with(if record { acc as usize } else { 0 }, || AtomicU32::new(GcParents::UNKNOWN));
        Live { base, bits, parents }
    }
    /// The first markers, if the link records them.
    pub fn into_parents(self) -> Option<GcParents> {
        let words: Vec<u32> = self.parents.into_iter().map(AtomicU32::into_inner).collect();
        (!words.is_empty()).then_some(GcParents { base: self.base, words })
    }
    #[inline]
    fn note(&self, section: InputSectionId, parent: impl FnOnce() -> u32) {
        if !self.parents.is_empty() {
            let index = self.base[section.file().index()] + section.section().get();
            self.parents[index as usize].store(parent(), Ordering::Relaxed);
        }
    }
    /// [`Self::mark`] for a section a live section refers to.
    #[inline]
    pub fn mark_from(&self, section: InputSectionId, from: InputSectionId) -> bool {
        let marked = self.mark(section);
        if marked {
            self.note(section, || GcParents::SECTION + self.base[from.file().index()] + from.section().get());
        }
        marked
    }
    /// [`Self::mark`] for a section that is live whatever refers to it.
    #[inline]
    pub fn mark_root(&self, section: InputSectionId) -> bool {
        let marked = self.mark(section);
        if marked {
            self.note(section, || GcParents::ROOT);
        }
        marked
    }
    /// [`Self::mark`] for a section the file keeps alive, by no section
    /// of its own that is marked (a personality its unwind records name).
    #[inline]
    pub fn mark_for(&self, section: InputSectionId, file: usize) -> bool {
        let marked = self.mark(section);
        if marked {
            self.note(section, || GcParents::FILE | file as u32);
        }
        marked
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
    pub fn get(&self, section: InputSectionId) -> bool {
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
    pub fn mark(&self, section: InputSectionId) -> bool {
        let (word, bit) = self.word_and_bit(section);
        if word.load(Ordering::Relaxed) & bit != 0 {
            return false;
        }
        word.fetch_or(bit, Ordering::Relaxed) & bit == 0
    }
}

/// Apply the precompute's sweep-eligibility bitmap: the work after the mark
/// is only liveness probes and bit sets, with no section flags or names.
pub fn sweep_pre(pre: &GcPre, live: &Live, files: &[FileRef], discarded: &mut [Option<Vec<bool>>]) {
    discarded.par_iter_mut().zip(pre.collectable.par_iter()).enumerate().for_each(|(fi, (disc, candidates))| {
        for (w, &word) in candidates.iter().enumerate() {
            let mut bits = word;
            while bits != 0 {
                let section_id = SectionId::from_usize_unchecked(w * 64 + bits.trailing_zeros() as usize);
                bits &= bits - 1;
                let section = InputSectionId::new(FileId::from_usize_unchecked(fi), section_id);
                if live.get(section) {
                    continue;
                }
                disc.get_or_insert_with(|| vec![false; files[fi].sections.len()])[section_id.index()] = true;
            }
        }
    });
}

/// An explicit KEEP of ordinary metadata roots its allocated relocation targets.
/// The live bitmap already reflects the actual script's KEEP selections.
pub fn kept_metadata_targets(
    live: &Live,
    files: &[FileRef<'_>],
    resolution: &bald_resolve_types::Resolution<'_>,
    discarded: &[Option<Vec<bool>>],
) -> Vec<InputSectionId> {
    let mut roots = Vec::new();
    for (file, object) in files.iter().enumerate() {
        if !object.name_flags.gc_metadata() {
            continue;
        }
        for section in ordinary_metadata_sections(object, file, live, discarded, true) {
            let Ok(relocations) = object.relas_for(section) else {
                continue;
            };
            for relocation in relocations {
                if let Some(target) = relocation_target(files, resolution, file, relocation.sym() as usize)
                    && !discarded[target.file().index()].as_ref().is_some_and(|mask| mask[target.section().index()])
                {
                    roots.push(target);
                }
            }
        }
    }
    roots
}

/// GNU drops ordinary metadata that refers into collected code. A COMDAT
/// loss predating GC still diagnoses, and debug/unwind holders keep tombstones.
pub fn sweep_metadata(
    pre: &GcPre,
    live: &Live,
    files: &[FileRef<'_>],
    resolution: &bald_resolve_types::Resolution<'_>,
    discarded: &mut [Option<Vec<bool>>],
) {
    let mut dropped = Vec::new();
    let mut debug_candidates = Vec::new();
    for (file, object) in files.iter().enumerate() {
        // GNU keeps ungrouped special sections only for objects with live code/data.
        let has_live_alloc = object.sections.iter().enumerate().any(|(section, header)| {
            header.sh_flags & bald_elf_types::SHF_ALLOC != 0
                && header.sh_type != bald_elf_types::SHT_NOTE
                && (live.get(InputSectionId::from_usize_unchecked(file, section))
                    || pre.collectable[file].get(section / 64).is_none_or(|word| word & (1u64 << (section % 64)) == 0))
                && !discarded[file].as_ref().is_some_and(|mask| mask[section])
        });
        if !has_live_alloc {
            for (section, header) in object.sections.iter().enumerate() {
                if header.sh_flags & (bald_elf_types::SHF_ALLOC | bald_elf_types::SHF_GROUP) == 0
                    && header.sh_type != bald_elf_types::SHT_NOTE
                    && object.sec_class[section].named()
                    && !live.get(InputSectionId::from_usize_unchecked(file, section))
                {
                    if bald_layout_bin_names::gnu_debugging_section(object.section_name(header)) {
                        if !discarded[file].as_ref().is_some_and(|mask| mask[section]) {
                            debug_candidates.push(InputSectionId::from_usize_unchecked(file, section));
                        }
                    } else {
                        discarded[file].get_or_insert_with(|| vec![false; object.sections.len()])[section] = true;
                    }
                }
            }
        }
        if !object.name_flags.gc_metadata() {
            continue;
        }
        for section in ordinary_metadata_sections(object, file, live, discarded, false) {
            // Malformed lazy tables stay for the ordinary fallible writer.
            let Ok(relocations) = object.relas_for(section) else {
                continue;
            };
            for relocation in relocations {
                if let Some(target) = relocation_target(files, resolution, file, relocation.sym() as usize)
                    && files[target.file().index()].sec_class[target.section().index()].alloc()
                    && !live.get(target)
                    && !discarded[target.file().index()].as_ref().is_some_and(|mask| mask[target.section().index()])
                {
                    dropped.push((file, section));
                    break;
                }
            }
        }
    }
    for (file, section) in dropped {
        discarded[file].get_or_insert_with(|| vec![false; files[file].sections.len()])[section] = true;
    }
    if !debug_candidates.is_empty() {
        debug::sweep(pre, live, files, resolution, discarded, debug_candidates);
    }
}

/// Named, non-allocated, non-note sections of `object` whose liveness is
/// `live_source`, excluding debug and unwind holders and discarded sections.
fn ordinary_metadata_sections<'a>(
    object: &'a FileRef<'_>,
    file: usize,
    live: &'a Live,
    discarded: &'a [Option<Vec<bool>>],
    live_source: bool,
) -> impl Iterator<Item = usize> + 'a {
    object.sections.iter().enumerate().filter_map(move |(section, header)| {
        if header.sh_flags & bald_elf_types::SHF_ALLOC != 0
            || header.sh_type == bald_elf_types::SHT_NOTE
            || !object.sec_class[section].named()
            || live.get(InputSectionId::from_usize_unchecked(file, section)) != live_source
            || discarded[file].as_ref().is_some_and(|mask| mask[section])
        {
            return None;
        }
        let name = object.section_name(header);
        (!bald_layout_bin_names::gnu_debugging_section(name) && !matches!(name, b".eh_frame" | b".gcc_except_table"))
            .then_some(section)
    })
}

/// The input section a relocation against `symbol` of `file` lands in.
fn relocation_target(
    files: &[FileRef<'_>],
    resolution: &bald_resolve_types::Resolution<'_>,
    file: usize,
    symbol: usize,
) -> Option<InputSectionId> {
    let object = &files[file];
    if symbol >= object.symbols.len() {
        None
    } else if symbol < object.first_global {
        object.sym_real_section(symbol).map(|section| InputSectionId::from_usize_unchecked(file, section.index()))
    } else {
        resolution.file_globals[file]
            .get(symbol - object.first_global)
            .and_then(|id| definition_section(files, resolution.globals[id.index()].def))
    }
}

/// Non-allocated link-order records inherit their owner's final discard state.
/// Resolve chains iteratively: every section is visited at most once.
pub fn sweep_link_order(files: &[FileRef<'_>], discarded: &mut [Option<Vec<bool>>]) {
    use bald_elf_types::SHF_LINK_ORDER;
    use rayon::prelude::*;
    // Each file's chains stay within that file, and touch only its own mask.
    files.par_iter().zip(discarded.par_iter_mut()).filter(|(obj, _)| obj.may_have_link_order).for_each(
        |(obj, discarded)| {
            let mut state = vec![LinkOrder::Unvisited; obj.sections.len()];
            let mut path = Vec::new();
            for start in 0..obj.sections.len() {
                if state[start] != LinkOrder::Unvisited || obj.sections[start].sh_flags & SHF_LINK_ORDER == 0 {
                    continue;
                }
                let mut at = start;
                let dead = loop {
                    if discarded.as_ref().is_some_and(|mask| mask[at]) {
                        break true;
                    }
                    match state[at] {
                        LinkOrder::Dead => break true,
                        // A chain back onto its own path is a cycle that reached no
                        // discarded owner, so it stays live.
                        LinkOrder::Live | LinkOrder::OnPath => break false,
                        LinkOrder::Unvisited => {}
                    }
                    if obj.sections[at].sh_flags & SHF_LINK_ORDER == 0 {
                        break false;
                    }
                    state[at] = LinkOrder::OnPath;
                    path.push(at);
                    let next = obj.sections[at].sh_link as usize;
                    if next == 0 || next >= obj.sections.len() {
                        break false;
                    }
                    at = next;
                };
                for at in path.drain(..) {
                    state[at] = if dead { LinkOrder::Dead } else { LinkOrder::Live };
                    if dead {
                        discarded.get_or_insert_with(|| vec![false; obj.sections.len()])[at] = true;
                    }
                }
            }
        },
    );
}

/// Where a section stands in `sweep_link_order`'s chain walk.
#[derive(Clone, Copy, PartialEq, Eq)]
enum LinkOrder {
    Unvisited,
    /// On the chain being walked now.
    OnPath,
    Live,
    Dead,
}

/// BFD cannot attach an undefined input PC symbol to a conditional FDE edge.
/// Its ordinary reference keeps the resolved function alive instead. Local or
/// input-defined symbols retain the usual function -> FDE direction.
pub fn gnu_frame_roots(
    pre: &GcPre<'_>,
    files: &[FileRef<'_>],
    live: &Live,
    work: &mut Vec<InputSectionId>,
    target: impl Fn(usize, usize) -> Option<InputSectionId>,
) {
    if pre.fde_groups.is_empty() {
        return;
    }
    for (file, &frames) in pre.fdes.iter().enumerate() {
        let object = files[file];
        for (symbol, _) in bald_gc_pre::FdeRecords::new(frames) {
            if symbol.index() >= object.first_global
                && object.symbols[symbol.index()].is_undef()
                && let Some(section) =
                    target(file, bald_gc_pre::dense_idx(pre.referenced[file], pre.rank[file], symbol.index()) as usize)
                && live.mark(section)
            {
                work.push(section);
            }
        }
    }
}
