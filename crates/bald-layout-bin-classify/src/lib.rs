//! Parallel input-section classification and packing.

use anyhow::{Result, bail};
use rayon::prelude::*;
use rustc_hash::FxHashMap;

use bald_arithmetic::align_up_pow2 as align_up;
use bald_elf::{SHF_EXECINSTR, SHF_LINK_ORDER, SHF_MERGE, SHF_WRITE, SHT_NOBITS};
use bald_input_storage::{LinkStorage, par_collect_ok};
use bald_input_types::{FileId, FileRef, InputSectionId, ObjectFile, SectionId};
use bald_layout_bin_merge_scan::is_mergeable;
use bald_layout_bin_names::{
    DebugOutput, SectionDisposition, decompressed_debug_suffix, incremental_pad_eligible,
    incremental_slot, is_eh_frame_section, is_gnu_property_section, is_riscv_attributes_section,
    name_irrelevant_type, orphan_output_name, section_disposition,
};
use bald_layout_bin_script::ContribRank;
use bald_layout_placement::Deletions;
use bald_layout_types::LinkWarning;
use bald_parallel_write::assume_init_prefix;

use bald_layout_bin_chunks::*;

/// Files almost always contribute to fewer than this many output names, where
/// pointer-first linear lookup is cheaper than allocating a table. Exotic
/// objects with thousands of orphan/custom sections must not turn the two
/// per-file classification passes into quadratic name walks, however.
const HASHED_NAME_LOOKUP_THRESHOLD: usize = 32;
type NameKey<'link> = (&'link [u8], ContribRank);

#[derive(Default)]
struct NameLookup<'link> {
    hashed: Option<FxHashMap<NameKey<'link>, usize>>,
}

impl<'link> NameLookup<'link> {
    fn intern(
        &mut self,
        names: &mut Vec<NameKey<'link>>,
        name: &'link [u8],
        rank: ContribRank,
    ) -> usize {
        let key = (name, rank);
        if let Some(hashed) = &mut self.hashed {
            if let Some(&index) = hashed.get(&key) {
                return index;
            }
            let index = names.len();
            names.push(key);
            hashed.insert(key, index);
            return index;
        }
        if let Some(index) = names.iter().position(|candidate| {
            (std::ptr::eq(candidate.0, name) || candidate.0 == name) && candidate.1 == rank
        }) {
            return index;
        }
        let index = names.len();
        names.push(key);
        if names.len() == HASHED_NAME_LOOKUP_THRESHOLD {
            self.hashed = Some(
                names
                    .iter()
                    .copied()
                    .enumerate()
                    .map(|(index, key)| (key, index))
                    .collect(),
            );
        }
        index
    }
}

#[derive(Default)]
struct ChunkLookup<'link> {
    hashed: Option<FxHashMap<NameKey<'link>, usize>>,
}

impl<'link> ChunkLookup<'link> {
    fn find(&self, chunks: &Chunks<'link>, name: &'link [u8], rank: ContribRank) -> Option<usize> {
        if let Some(hashed) = &self.hashed {
            return hashed.get(&(name, rank)).copied();
        }
        chunks.as_slice().iter().position(|chunk| {
            (std::ptr::eq(chunk.name, name) || chunk.name == name) && chunk.rank == rank
        })
    }

    fn inserted(&mut self, chunks: &Chunks<'link>, index: usize) {
        let chunk = &chunks.as_slice()[index];
        if let Some(hashed) = &mut self.hashed {
            hashed.insert((chunk.name, chunk.rank), index);
        } else if chunks.as_slice().len() == HASHED_NAME_LOOKUP_THRESHOLD {
            self.hashed = Some(
                chunks
                    .as_slice()
                    .iter()
                    .enumerate()
                    .map(|(index, chunk)| ((chunk.name, chunk.rank), index))
                    .collect(),
            );
        }
    }
}

/// Pre-computed per-file classification (pass A of parallel binning),
/// produced OUTSIDE layout so it can overlap symbol resolution: classify
/// reads only the parsed sections, the comdat masks, and --strip-debug —
/// nothing resolution computes. Valid for exactly one bin_sections call
/// with empty deletions and the same discard masks (gc-sections and riscv
/// relaxation both invalidate it; callers pass None there). Relaxation's
/// code-only re-binning reuses a clone: packing applies the deletions.
#[derive(Clone)]
pub struct PreClass<'link> {
    pub per_file: Vec<PreFile<'link>>,
}

/// One file's name-heavy classification. `active` is the compact stream of
/// (section index, class) records which survived the classification pre-pass.
/// No dense table is needed: every consumer walks only this stream.
#[derive(Clone, Copy)]
pub struct PreFile<'link> {
    pub active: ActiveSet<'link>,
    pub stack_exec: bool,
    /// Distinct (output name, script spec rank) pairs of this file, in
    /// first-use order; `PreSec::Place` entries index it. Without a script
    /// every rank is `ORPHAN` and this is just the names.
    pub names: &'link [(&'link [u8], ContribRank)],
    /// Init/fini-array contributors. GC pins these sections by name, so a
    /// list built before the mark remains valid afterwards.
    pub priority_secs: &'link [SectionId],
    /// SHF_LINK_ORDER sections (see `FileBin::link_order_secs`).
    pub link_order_secs: &'link [SectionId],
    /// GNU warning records found in the same section-name walk. The section
    /// identity lets the later pack step apply any GC-expanded discard mask.
    pub warning_secs: &'link [(SectionId, LinkWarning<'link>)],
    /// `-z keep-text-section-prefix`, for names the pack step recomputes.
    pub keep_text_prefix: bool,
}

/// What layout will do with a section, decided by the name-heavy half of
/// classification (name decode, output_name mapping, mergeability probe).
/// Everything here depends only on the parsed section and the COMDAT
/// masks — which are final BEFORE resolution — never on gc-sections'
/// later discards, so the pre-pass overlaps resolve even for gc links;
/// only the cheap chunk PACKING (`pack_file`) waits for the final masks.
#[derive(Clone, Copy)]
pub enum PreSec {
    Merge,
    Property,
    RiscvAttrs,
    EhFrame,
    /// Placed under the output name at this index in the file's name
    /// table. The packed active stream carries the first 251 indices
    /// directly; its overflow code makes packing recompute `output_name`
    /// for later distinct names instead of limiting valid inputs.
    Place(u8),
}

impl PreSec {
    const PACKED_PLACE_MAX: u8 = 250;
    const PACKED_PLACE_OVERFLOW: u8 = 251;
    const PACKED_MERGE: u8 = 252;
    const PACKED_PROPERTY: u8 = 253;
    const PACKED_RISCV_ATTRS: u8 = 254;
    const PACKED_EH_FRAME: u8 = 255;

    #[inline]
    fn packed(self) -> u8 {
        match self {
            PreSec::Place(ni) if ni <= Self::PACKED_PLACE_MAX => ni,
            PreSec::Place(_) => Self::PACKED_PLACE_OVERFLOW,
            PreSec::Merge => Self::PACKED_MERGE,
            PreSec::Property => Self::PACKED_PROPERTY,
            PreSec::RiscvAttrs => Self::PACKED_RISCV_ATTRS,
            PreSec::EhFrame => Self::PACKED_EH_FRAME,
        }
    }

    #[inline]
    fn unpacked(code: u8) -> Self {
        match code {
            Self::PACKED_PLACE_OVERFLOW => PreSec::Place(PLACE_OVERFLOW),
            Self::PACKED_MERGE => PreSec::Merge,
            Self::PACKED_PROPERTY => PreSec::Property,
            Self::PACKED_RISCV_ATTRS => PreSec::RiscvAttrs,
            Self::PACKED_EH_FRAME => PreSec::EhFrame,
            ni => PreSec::Place(ni),
        }
    }
}

/// Compact preclassification stream. Normal ELF files use one 32-bit word
/// per placeable section: 24 bits of section index and eight bits of class.
/// The wide form preserves support for extreme files with 16M+ sections.
#[derive(Clone, Copy)]
pub enum ActiveSet<'link> {
    Packed(&'link [u32]),
    Wide(&'link [u64]),
}

impl ActiveSet<'_> {
    #[inline]
    pub fn iter(&self) -> ActiveIter<'_> {
        match self {
            ActiveSet::Packed(words) => ActiveIter::Packed(words.iter()),
            ActiveSet::Wide(words) => ActiveIter::Wide(words.iter()),
        }
    }
}

pub enum ActiveIter<'a> {
    Packed(std::slice::Iter<'a, u32>),
    Wide(std::slice::Iter<'a, u64>),
}

impl Iterator for ActiveIter<'_> {
    type Item = (usize, PreSec);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let word = match self {
            ActiveIter::Packed(words) => *words.next()? as u64,
            ActiveIter::Wide(words) => *words.next()?,
        };
        Some(((word >> 8) as usize, PreSec::unpacked(word as u8)))
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            ActiveIter::Packed(words) => words.size_hint(),
            ActiveIter::Wide(words) => words.size_hint(),
        }
    }
}

impl ExactSizeIterator for ActiveIter<'_> {}

/// In-memory `Place` payload used to request an output-name recomputation.
pub const PLACE_OVERFLOW: u8 = u8::MAX;

fn retain_script_name<'script, 'link>(
    storage: &'link LinkStorage,
    retained: &mut Vec<(&'script [u8], &'link [u8])>,
    name: &'script [u8],
) -> &'link [u8] {
    if let Some((_, retained)) = retained.iter().find(|(candidate, _)| *candidate == name) {
        return retained;
    }
    let copy = storage.with_arena(|arena| arena.aligned_copy(name));
    retained.push((name, copy));
    copy
}

/// Run the name-heavy classification pre-pass ahead of time (parallel per
/// file). Returns None below the parallel-binning cutoff — the serial walk
/// re-derives everything anyway.
pub fn classify_all<'link>(
    storage: &'link LinkStorage,
    files: &[FileRef<'link>],
    discarded: &[Option<Vec<bool>>],
    strip_debug: DebugOutput,
    script: Option<&bald_script_sections::Sections>,
    keep_text_prefix: bool,
) -> Result<Option<PreClass<'link>>> {
    let total_sections: usize = files.iter().map(|o| o.sections.len()).sum();
    if !bald_performance_policy::merge::PRODUCTION.parallel_bin(total_sections) {
        return Ok(None);
    }
    let per_file = par_collect_ok(files.par_iter().enumerate().map(|(fi, obj)| {
        let discarded = discarded[fi].as_deref();
        prepass_file(
            storage,
            obj,
            discarded,
            strip_debug,
            script,
            keep_text_prefix,
        )
    }))?;
    Ok(Some(PreClass { per_file }))
}

/// The name-heavy half of classify: decide each section's PreSec. Reads
/// only the parsed object, the COMDAT mask, and --strip-debug.
fn prepass_file<'link>(
    storage: &'link LinkStorage,
    obj: &ObjectFile<'link>,
    comdat_mask: Option<&[bool]>,
    strip_debug: DebugOutput,
    script: Option<&bald_script_sections::Sections>,
    keep_text_prefix: bool,
) -> Result<PreFile<'link>> {
    const PACKED_SECTION_LIMIT: usize = 1 << 24;
    enum ActiveBuffer<'a> {
        Packed(&'a mut [std::mem::MaybeUninit<u32>]),
        Wide(&'a mut [std::mem::MaybeUninit<u64>]),
    }
    let mut active_buf = storage.with_arena(|arena| {
        if obj.sections.len() <= PACKED_SECTION_LIMIT {
            ActiveBuffer::Packed(arena.slice_uninit(obj.sections.len()))
        } else {
            ActiveBuffer::Wide(arena.slice_uninit(obj.sections.len()))
        }
    });
    let mut active_n = 0usize;
    let mut stack_exec = false;
    let mut priority_secs: Vec<SectionId> = Vec::new();
    let mut link_order_secs: Vec<SectionId> = Vec::new();
    let mut warning_secs: Vec<(SectionId, LinkWarning<'link>)> = Vec::new();
    // Distinct output names of this file, in first-use order; Place
    // entries index it. A file rarely has more than a dozen.
    let mut onames: Vec<(&'link [u8], ContribRank)> = Vec::new();
    let mut oname_lookup = NameLookup::default();
    let mut script_names = Vec::new();
    for (shndx, shdr) in obj.sections.iter().enumerate() {
        // These types are never placed, and their names are deliberately
        // left lazy by the parser. Test the structural verdict before asking
        // for a name; `.rela.*` alone mirrors ~12 MB of mangled names on W8.
        if name_irrelevant_type(shdr.sh_type) {
            continue;
        }
        if comdat_mask.is_some_and(|m| m[shndx]) {
            // Preserve the old ordering's executable-stack side effect even
            // for the pathological case where the marker is a COMDAT loser.
            // The flags gate makes real COMDAT data skip even this O(1)
            // cached-name lookup.
            if shdr.sh_flags & SHF_EXECINSTR != 0 && obj.section_name(shdr) == b".note.GNU-stack" {
                stack_exec = true;
            }
            continue;
        }
        let raw_name = obj.section_name(shdr);
        let in_name = match decompressed_debug_suffix(obj, shndx, raw_name) {
            Some(suffix) => {
                let renamed = [b".debug_", suffix].concat();
                storage.retain(renamed)
            }
            None => raw_name,
        };
        match section_disposition(shdr, in_name, strip_debug) {
            SectionDisposition::Placed => {}
            SectionDisposition::LinkWarning(symbol) => {
                warning_secs.push((
                    SectionId::from_usize_unchecked(shndx),
                    LinkWarning {
                        symbol,
                        text: obj.section_bytes(shndx)?,
                    },
                ));
                continue;
            }
            SectionDisposition::Dropped => {
                if in_name == b".note.GNU-stack" && shdr.sh_flags & SHF_EXECINSTR != 0 {
                    stack_exec = true;
                }
                continue;
            }
        }
        // Where a script sends this section, asked once. `/DISCARD/`
        // outranks every special case below it, and a section a spec claims
        // is placed whole rather than merge-deduplicated (see the serial
        // walk for why).
        let placed = match script {
            Some(sc) => sc.place(obj.name, in_name, shdr.sh_flags),
            None => None,
        };
        if placed == Some(bald_script_sections::Place::Discard) {
            continue;
        }
        let claimed = matches!(placed, Some(bald_script_sections::Place::Into { .. }));
        let class = if !claimed
            && shdr.sh_flags & SHF_MERGE != 0
            && is_mergeable(
                shdr,
                obj.section_bytes(shndx)?,
                !obj.relas_for(shndx)?.is_empty(),
            ) {
            PreSec::Merge
        } else if is_gnu_property_section(in_name) {
            PreSec::Property
        } else if is_riscv_attributes_section(in_name, obj.e_machine) {
            PreSec::RiscvAttrs
        } else if is_eh_frame_section(in_name) {
            PreSec::EhFrame
        } else {
            let (oname, rank) = match placed {
                Some(bald_script_sections::Place::Into { name, rank, .. }) => (
                    retain_script_name(storage, &mut script_names, name),
                    ContribRank::named(rank)?,
                ),
                _ => (
                    orphan_output_name(obj.name, in_name, keep_text_prefix),
                    ContribRank::ORPHAN,
                ),
            };
            // Under a script the priority sort does not run: the script's
            // own SORT_BY_INIT_PRIORITY is what orders these.
            if script.is_none() && (oname == b".init_array" || oname == b".fini_array") {
                priority_secs.push(SectionId::from_usize_unchecked(shndx));
            }
            if shdr.sh_flags & SHF_LINK_ORDER != 0 {
                link_order_secs.push(SectionId::from_usize_unchecked(shndx));
            }
            let ni = oname_lookup.intern(&mut onames, oname, rank);
            PreSec::Place(if ni >= PLACE_OVERFLOW as usize {
                PLACE_OVERFLOW
            } else {
                ni as u8
            })
        };
        let code = class.packed();
        match &mut active_buf {
            ActiveBuffer::Packed(buf) => {
                buf[active_n].write(((shndx as u32) << 8) | code as u32);
            }
            ActiveBuffer::Wide(buf) => {
                buf[active_n].write(((shndx as u64) << 8) | code as u64);
            }
        }
        active_n += 1;
    }
    let names: &'link [(&'link [u8], ContribRank)] = {
        let m = storage.with_arena(|arena| {
            arena.slice(onames.len(), (b"" as &'link [u8], ContribRank::ORPHAN))
        });
        m.copy_from_slice(&onames);
        &*m
    };
    let link_order_secs: &'link [SectionId] = {
        let m = storage.with_arena(|arena| arena.slice_zeroed(link_order_secs.len()));
        m.copy_from_slice(&link_order_secs);
        m
    };
    let priority_secs: &'link [SectionId] = {
        let m = storage.with_arena(|arena| arena.slice_zeroed(priority_secs.len()));
        m.copy_from_slice(&priority_secs);
        &*m
    };
    let warning_secs: &'link [(SectionId, LinkWarning<'link>)] = {
        let m = storage.with_arena(|arena| {
            arena.slice(
                warning_secs.len(),
                (
                    SectionId::from_u32(0),
                    LinkWarning {
                        symbol: b"",
                        text: b"",
                    },
                ),
            )
        });
        m.copy_from_slice(&warning_secs);
        &*m
    };
    // SAFETY: exactly `active_n` consecutive slots were initialised above;
    // the arena owns the allocation for the duration of the link.
    let active = match active_buf {
        ActiveBuffer::Packed(buf) => {
            ActiveSet::Packed(unsafe { assume_init_prefix(buf, active_n) })
        }
        ActiveBuffer::Wide(buf) => ActiveSet::Wide(unsafe { assume_init_prefix(buf, active_n) }),
    };
    Ok(PreFile {
        active,
        stack_exec,
        names,
        priority_secs,
        link_order_secs,
        warning_secs,
        keep_text_prefix,
    })
}

/// The cheap half of classify: pack a file's placed sections into chunks
/// from its pre-pass, consulting the CURRENT discard mask (which by now
/// may include gc-sections' additions — a superset of what the pre-pass
/// saw, so re-dropping here is exactly classify-after-gc). No name is
/// decoded: chunk keys compare by output_name's interned pointers.
#[expect(
    clippy::too_many_arguments,
    reason = "the per-file worker intentionally receives eight independent narrow inputs"
)]
pub fn pack_file<'link>(
    storage: &'link LinkStorage,
    file: FileId,
    obj: &ObjectFile<'link>,
    script: Option<&bald_script_sections::Sections>,
    pre: PreFile<'link>,
    comdat_mask: Option<&[bool]>,
    deletions: &Deletions,
    incremental: bool,
) -> Result<&'link mut FileBin<'link>> {
    let PreFile {
        active,
        stack_exec,
        names,
        priority_secs,
        link_order_secs,
        warning_secs,
        keep_text_prefix,
    } = pre;
    let (classes, fb, merge_buf, special_buf) = storage.with_arena(|arena| {
        let classes = arena.slice(obj.sections.len(), SecClass::Dropped);
        let fb = arena.boxed(FileBin {
            classes: &[],
            active_secs: Some(active),
            chunks: Chunks::new(),
            stack_exec,
            merge_secs: &[],
            special_secs: &[],
            priority_secs,
            link_order_secs,
            warning_secs,
            has_eh_frame: false,
        });
        let merge_buf = arena.slice_zeroed::<SectionId>(obj.sections.len());
        let special_buf = arena.slice_zeroed::<SectionId>(obj.sections.len());
        (classes, fb, merge_buf, special_buf)
    });
    let mut merge_n = 0usize;
    let mut special_n = 0usize;
    let mut chunk_lookup = ChunkLookup::default();
    for (shndx, p) in active.iter() {
        if comdat_mask.is_some_and(|m| m[shndx]) {
            continue; // gc-sections addition; classes[shndx] stays Dropped
        }
        match p {
            PreSec::Merge => {
                classes[shndx] = SecClass::Merge;
                merge_buf[merge_n] = SectionId::from_usize_unchecked(shndx);
                merge_n += 1;
            }
            PreSec::Property => {
                classes[shndx] = SecClass::Property;
                special_buf[special_n] = SectionId::from_usize_unchecked(shndx);
                special_n += 1;
            }
            PreSec::RiscvAttrs => {
                classes[shndx] = SecClass::RiscvAttrs;
                special_buf[special_n] = SectionId::from_usize_unchecked(shndx);
                special_n += 1;
            }
            PreSec::EhFrame => {
                classes[shndx] = SecClass::EhFrame;
                fb.has_eh_frame = true;
            }
            PreSec::Place(ni) => {
                let (name, rank) = if ni == PLACE_OVERFLOW {
                    // Past the packed index range: recompute what
                    // classification decided, script and all.
                    let in_name = obj.section_name(&obj.sections[shndx]);
                    match script
                        .and_then(|sc| sc.place(obj.name, in_name, obj.sections[shndx].sh_flags))
                    {
                        Some(bald_script_sections::Place::Into { name, rank, .. }) => (
                            storage.with_arena(|arena| arena.aligned_copy(name)),
                            ContribRank::named(rank)?,
                        ),
                        _ => (
                            orphan_output_name(obj.name, in_name, keep_text_prefix),
                            ContribRank::ORPHAN,
                        ),
                    }
                } else {
                    names[ni as usize]
                };
                let shdr = &obj.sections[shndx];
                let (sec_size, align) = obj.section_geometry(shndx);
                let sec_size = sec_size
                    - deletions.total(InputSectionId::new(
                        file,
                        SectionId::from_usize_unchecked(shndx),
                    ));
                if !align.is_power_of_two() {
                    bail!(
                        "{}: section alignment {} is not a power of two",
                        obj.name,
                        align
                    );
                }
                let ci = match chunk_lookup.find(&fb.chunks, name, rank) {
                    Some(ci) => ci,
                    None => {
                        let ci = fb.chunks.push(Chunk {
                            name,
                            rank,
                            first_flags: shdr.sh_flags,
                            wx: 0,
                            sh_type: shdr.sh_type,
                            size: 0,
                            align: 1,
                        });
                        chunk_lookup.inserted(&fb.chunks, ci);
                        ci
                    }
                };
                let c = &mut fb.chunks.as_mut_slice()[ci];
                c.wx |= shdr.sh_flags & (SHF_WRITE | SHF_EXECINSTR);
                if c.sh_type == SHT_NOBITS && shdr.sh_type != SHT_NOBITS {
                    c.sh_type = shdr.sh_type;
                }
                c.align = c.align.max(align);
                c.size = align_up(c.size, align);
                if c.size > u32::MAX as u64 {
                    return Err(bald_error::unsupported(format!(
                        "{}: sections named {} exceed 4GiB in one object",
                        obj.name,
                        String::from_utf8_lossy(c.name)
                    )));
                }
                classes[shndx] = SecClass::Normal {
                    chunk: ChunkId::from_usize_unchecked(ci),
                    rel: c.size as u32,
                };
                c.size +=
                    if incremental && incremental_pad_eligible(shdr.sh_type, shdr.sh_flags, name) {
                        incremental_slot(sec_size)
                    } else {
                        sec_size
                    };
            }
        }
    }
    fb.classes = classes;
    fb.merge_secs = &merge_buf[..merge_n];
    fb.special_secs = &special_buf[..special_n];
    Ok(fb)
}

pub struct FileBin<'link> {
    pub classes: &'link [SecClass],
    /// Compact classification stream from `PreClass`. When present, the
    /// placement scatter can leave the pre-filled Dropped entries alone and
    /// visit only sections which classification said could be placed.
    pub active_secs: Option<ActiveSet<'link>>,
    pub chunks: Chunks<'link>,
    pub stack_exec: bool,
    /// Section indices classified Merge / Property / RiscvAttrs, so the
    /// serial fold visits them directly instead of re-scanning every class
    /// of every file (a full pass over all sections in the link).
    pub merge_secs: &'link [SectionId],
    pub special_secs: &'link [SectionId],
    /// Init/fini-array contributors compacted during classification.
    pub priority_secs: &'link [SectionId],
    /// Sections with SHF_LINK_ORDER: their output order has to follow the
    /// order of the sections they point at, so layout needs to know which
    /// they are.
    pub link_order_secs: &'link [SectionId],
    /// Warning records discovered during classification, paired with their
    /// section so a preclassified file can be filtered by the final mask.
    pub warning_secs: &'link [(SectionId, LinkWarning<'link>)],
    pub has_eh_frame: bool,
}

/// Classify one file's sections and pack its placed sections into per-output-
/// name chunks. Pure per-file work — runs in parallel across files.
#[expect(
    clippy::too_many_arguments,
    reason = "the per-file worker intentionally receives nine independent narrow inputs"
)]
pub fn classify_file<'link>(
    storage: &'link LinkStorage,
    file: FileId,
    obj: &ObjectFile<'link>,
    comdat_mask: Option<&[bool]>,
    strip_debug: DebugOutput,
    deletions: &Deletions,
    incremental: bool,
    script: Option<&bald_script_sections::Sections>,
    keep_text_prefix: bool,
) -> Result<&'link mut FileBin<'link>> {
    let (classes, fb, merge_buf, special_buf) = storage.with_arena(|arena| {
        let classes = arena.slice(obj.sections.len(), SecClass::Dropped);
        // The FileBin is built IN the arena from the start: its inline chunk
        // array makes it ~500 bytes, and building it on the stack then moving it
        // into `arena_box` at the end was a per-file memcpy on the profile.
        // `classes` stays a local mutable slice during the loop (the field would
        // alias it) and is attached at the end.
        let fb = arena.boxed(FileBin {
            classes: &[],
            active_secs: None,
            chunks: Chunks::new(),
            stack_exec: false,
            merge_secs: &[],
            special_secs: &[],
            priority_secs: &[],
            link_order_secs: &[],
            warning_secs: &[],
            has_eh_frame: false,
        });
        let merge_buf = arena.slice_zeroed::<SectionId>(obj.sections.len());
        let special_buf = arena.slice_zeroed::<SectionId>(obj.sections.len());
        (classes, fb, merge_buf, special_buf)
    });
    let mut script_names = Vec::new();
    // Arena-backed at full section capacity (a few dozen bytes of slack per
    // file) instead of heap Vecs: these are 0–2 entries for almost every
    // file, and the empty-Vec first-push malloc plus the eventual free was a
    // measurable per-file cost. The slices live as long as the link, like
    // every other arena table.
    let mut merge_n = 0usize;
    let mut special_n = 0usize;
    let mut priority_secs: Vec<SectionId> = Vec::new();
    let mut link_order_secs: Vec<SectionId> = Vec::new();
    let mut warning_secs: Vec<(SectionId, LinkWarning<'link>)> = Vec::new();
    let mut chunk_lookup = ChunkLookup::default();
    for (shndx, shdr) in obj.sections.iter().enumerate() {
        if name_irrelevant_type(shdr.sh_type) {
            continue;
        }
        if comdat_mask.is_some_and(|m| m[shndx]) {
            if shdr.sh_flags & SHF_EXECINSTR != 0 && obj.section_name(shdr) == b".note.GNU-stack" {
                fb.stack_exec = true;
            }
            continue;
        }
        let raw_name = obj.section_name(shdr);
        let in_name = match decompressed_debug_suffix(obj, shndx, raw_name) {
            Some(suffix) => {
                let renamed = [b".debug_", suffix].concat();
                storage.retain(renamed)
            }
            None => raw_name,
        };
        match section_disposition(shdr, in_name, strip_debug) {
            SectionDisposition::Placed => {}
            SectionDisposition::LinkWarning(symbol) => {
                warning_secs.push((
                    SectionId::from_usize_unchecked(shndx),
                    LinkWarning {
                        symbol,
                        text: obj.section_bytes(shndx)?,
                    },
                ));
                classes[shndx] = SecClass::Dropped;
                continue;
            }
            SectionDisposition::Dropped => {
                if in_name == b".note.GNU-stack" && shdr.sh_flags & SHF_EXECINSTR != 0 {
                    fb.stack_exec = true;
                }
                classes[shndx] = SecClass::Dropped;
                continue;
            }
        }
        // Where a script sends this section (see `prepass_file`).
        let placed = match script {
            Some(sc) => sc.place(obj.name, in_name, shdr.sh_flags),
            None => None,
        };
        if placed == Some(bald_script_sections::Place::Discard) {
            classes[shndx] = SecClass::Dropped;
            continue;
        }
        let claimed = matches!(placed, Some(bald_script_sections::Place::Into { .. }));
        if !claimed
            && shdr.sh_flags & SHF_MERGE != 0
            && is_mergeable(
                shdr,
                obj.section_bytes(shndx)?,
                !obj.relas_for(shndx)?.is_empty(),
            )
        {
            classes[shndx] = SecClass::Merge;
            merge_buf[merge_n] = SectionId::from_usize_unchecked(shndx);
            merge_n += 1;
            continue;
        }
        if is_gnu_property_section(in_name) {
            classes[shndx] = SecClass::Property;
            special_buf[special_n] = SectionId::from_usize_unchecked(shndx);
            special_n += 1;
            continue;
        }
        if is_riscv_attributes_section(in_name, obj.e_machine) {
            classes[shndx] = SecClass::RiscvAttrs;
            special_buf[special_n] = SectionId::from_usize_unchecked(shndx);
            special_n += 1;
            continue;
        }
        if is_eh_frame_section(in_name) {
            classes[shndx] = SecClass::EhFrame;
            fb.has_eh_frame = true;
            continue;
        }
        let (name, rank) = match placed {
            Some(bald_script_sections::Place::Into { name, rank, .. }) => (
                retain_script_name(storage, &mut script_names, name),
                ContribRank::named(rank)?,
            ),
            _ => (
                orphan_output_name(obj.name, in_name, keep_text_prefix),
                ContribRank::ORPHAN,
            ),
        };
        if script.is_none() && (name == b".init_array" || name == b".fini_array") {
            priority_secs.push(SectionId::from_usize_unchecked(shndx));
        }
        if shdr.sh_flags & SHF_LINK_ORDER != 0 {
            link_order_secs.push(SectionId::from_usize_unchecked(shndx));
        }
        let (sec_size, align) = obj.section_geometry(shndx);
        let sec_size = sec_size
            - deletions.total(InputSectionId::new(
                file,
                SectionId::from_usize_unchecked(shndx),
            ));
        if !align.is_power_of_two() {
            bail!(
                "{}: section alignment {} is not a power of two",
                obj.name,
                align
            );
        }
        let ci = match chunk_lookup.find(&fb.chunks, name, rank) {
            Some(ci) => ci,
            None => {
                let ci = fb.chunks.push(Chunk {
                    name,
                    rank,
                    first_flags: shdr.sh_flags,
                    wx: 0,
                    sh_type: shdr.sh_type,
                    size: 0,
                    align: 1,
                });
                chunk_lookup.inserted(&fb.chunks, ci);
                ci
            }
        };
        let c = &mut fb.chunks.as_mut_slice()[ci];
        c.wx |= shdr.sh_flags & (SHF_WRITE | SHF_EXECINSTR);
        if c.sh_type == SHT_NOBITS && shdr.sh_type != SHT_NOBITS {
            c.sh_type = shdr.sh_type;
        }
        c.align = c.align.max(align);
        c.size = align_up(c.size, align);
        if c.size > u32::MAX as u64 {
            return Err(bald_error::unsupported(format!(
                "{}: sections named {} exceed 4GiB in one object",
                obj.name,
                String::from_utf8_lossy(c.name)
            )));
        }
        classes[shndx] = SecClass::Normal {
            chunk: ChunkId::from_usize_unchecked(ci),
            rel: c.size as u32,
        };
        c.size += if incremental && incremental_pad_eligible(shdr.sh_type, shdr.sh_flags, c.name) {
            incremental_slot(sec_size)
        } else {
            sec_size
        };
    }
    // Arena-boxed: FileBin carries an inline chunk array, and letting the
    // fallible parallel collect shuffle ~half-KB values through its merge
    // buffers measured as megabytes of memcpy.
    fb.classes = classes;
    fb.merge_secs = &merge_buf[..merge_n];
    fb.special_secs = &special_buf[..special_n];
    let priority_buf = storage.with_arena(|arena| arena.slice_zeroed(priority_secs.len()));
    priority_buf.copy_from_slice(&priority_secs);
    fb.priority_secs = priority_buf;
    let warning_buf = storage.with_arena(|arena| {
        arena.slice(
            warning_secs.len(),
            (
                SectionId::from_u32(0),
                LinkWarning {
                    symbol: b"",
                    text: b"",
                },
            ),
        )
    });
    warning_buf.copy_from_slice(&warning_secs);
    fb.warning_secs = warning_buf;
    let link_order_buf = storage.with_arena(|arena| arena.slice_zeroed(link_order_secs.len()));
    link_order_buf.copy_from_slice(&link_order_secs);
    fb.link_order_secs = link_order_buf;
    Ok(fb)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn distinct_names(count: usize) -> Vec<&'static [u8]> {
        (0..count)
            .map(|index| {
                let name: &'static mut [u8] =
                    Box::leak(format!(".custom.{index}").into_bytes().into_boxed_slice());
                &*name
            })
            .collect()
    }

    #[test]
    fn name_lookup_switches_to_hashing_without_changing_first_use_order() {
        let names = distinct_names(HASHED_NAME_LOOKUP_THRESHOLD + 4);
        let mut entries = Vec::new();
        let mut lookup = NameLookup::default();
        for (index, &name) in names.iter().enumerate() {
            assert_eq!(
                lookup.intern(&mut entries, name, ContribRank::ORPHAN),
                index
            );
        }
        assert!(lookup.hashed.is_some());
        let equal_but_distinct: &'static [u8] = Box::leak(names[7].to_vec().into_boxed_slice());
        assert_eq!(
            lookup.intern(&mut entries, equal_but_distinct, ContribRank::ORPHAN),
            7
        );
        assert_eq!(entries.len(), names.len());
    }

    #[test]
    fn chunk_lookup_indexes_exotic_tail_and_preserves_content_equality() {
        let names = distinct_names(HASHED_NAME_LOOKUP_THRESHOLD + 4);
        let mut chunks = Chunks::new();
        let mut lookup = ChunkLookup::default();
        for (index, &name) in names.iter().enumerate() {
            assert_eq!(lookup.find(&chunks, name, ContribRank::ORPHAN), None);
            let inserted = chunks.push(Chunk {
                name,
                rank: ContribRank::ORPHAN,
                first_flags: 0,
                wx: 0,
                sh_type: 1,
                size: 0,
                align: 1,
            });
            lookup.inserted(&chunks, inserted);
            assert_eq!(inserted, index);
        }
        assert!(lookup.hashed.is_some());
        let equal_but_distinct: &'static [u8] = Box::leak(names[11].to_vec().into_boxed_slice());
        assert_eq!(
            lookup.find(&chunks, equal_but_distinct, ContribRank::ORPHAN),
            Some(11)
        );
    }
}
