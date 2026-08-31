//! Parallel input-section classification and packing.

use anyhow::{Result, bail};
use rayon::prelude::*;

use bald_arithmetic::align_up_pow2 as align_up;
use bald_elf::{SHF_EXCLUDE, SHF_EXECINSTR, SHF_LINK_ORDER, SHF_MERGE, SHF_WRITE, SHT_NOBITS};
use bald_input_storage::{LinkStorage, par_collect_ok};
use bald_input_types::{FileId, FileRef, InputSectionId, ObjectFile, SectionId};
use bald_layout_bin_merge_scan::is_mergeable;
use bald_layout_bin_names::{
    SectionDisposition, incremental_pad_eligible, incremental_slot, is_linker_ir_section,
    name_irrelevant_type, output_name_from, section_disposition,
};
use bald_layout_bin_script::ContribRank;
use bald_layout_types::{Deletions, LinkWarning};
use bald_parallel_write::{assume_init_prefix, assume_init_prefix_mut};

bald_id::define_u32_id! {
    /// Index of one file-local output-name chunk.
    pub struct ChunkId;
}

/// The semantic destination of an input section, before either the serial
/// or parallel packer chooses its storage and output-offset strategy.
#[derive(Clone, Copy)]
pub enum SectionRoute<'script> {
    Dropped,
    Merge,
    Property,
    RiscvAttrs,
    EhFrame,
    Place(Option<bald_script_sections::Place<'script>>),
}

/// Classification facts shared by the serial walk and both parallel paths.
/// Keeping this result small lets the helper inline away while ensuring the
/// three execution strategies cannot acquire different section semantics.
#[derive(Clone, Copy)]
pub struct SectionSemantics<'link, 'script> {
    pub input_name: &'link [u8],
    pub warning_symbol: Option<&'link [u8]>,
    pub route: SectionRoute<'script>,
}

/// Decode the effective input name and decide its semantic destination.
///
/// This deliberately includes the potentially expensive mergeability probe:
/// all callers retain the SHF_MERGE short circuit, so ordinary sections do
/// not fetch bytes or relocations. The serial and parallel callers remain
/// separate only for their materially different storage and packing loops.
#[inline]
pub fn classify_section<'link, 'script>(
    storage: &'link LinkStorage,
    obj: &ObjectFile<'link>,
    shndx: usize,
    strip_debug: bool,
    relocatable: bool,
    script: Option<&'script bald_script_sections::Sections>,
) -> Result<SectionSemantics<'link, 'script>> {
    let shdr = &obj.sections[shndx];
    debug_assert!(!name_irrelevant_type(shdr.sh_type));
    let input_name = match obj.section_name(shdr) {
        name if name.starts_with(b".zdebug_")
            && obj
                .decompressed
                .is_some_and(|map| map.contains_key(&(shndx as u32))) =>
        {
            let renamed = [b".debug_", &name[b".zdebug_".len()..]].concat();
            storage.retain(renamed)
        }
        name => name,
    };
    let disposition = section_disposition(shdr, input_name, strip_debug);
    let warning_symbol = match disposition {
        SectionDisposition::LinkWarning(symbol) => Some(symbol),
        _ => None,
    };
    let retained_by_relocatable = relocatable
        && (is_linker_ir_section(input_name)
            || shdr.sh_flags & SHF_EXCLUDE != 0
            || warning_symbol.is_some());
    if !matches!(disposition, SectionDisposition::Placed) && !retained_by_relocatable {
        return Ok(SectionSemantics {
            input_name,
            warning_symbol,
            route: SectionRoute::Dropped,
        });
    }

    let placed = script.and_then(|sections| sections.place(obj.name, input_name, shdr.sh_flags));
    if placed == Some(bald_script_sections::Place::Discard) {
        return Ok(SectionSemantics {
            input_name,
            warning_symbol,
            route: SectionRoute::Dropped,
        });
    }
    let claimed = matches!(placed, Some(bald_script_sections::Place::Into { .. }));
    let route = if !relocatable
        && !claimed
        && shdr.sh_flags & SHF_MERGE != 0
        && is_mergeable(
            shdr,
            obj.section_bytes(shndx)?,
            !obj.relas_for(shndx)?.is_empty(),
        ) {
        SectionRoute::Merge
    } else if input_name == b".note.gnu.property" {
        SectionRoute::Property
    } else if input_name == b".riscv.attributes" {
        SectionRoute::RiscvAttrs
    } else if !relocatable
        && (input_name == b".eh_frame"
            || (input_name.starts_with(b".eh_frame") && input_name.get(9) == Some(&b'.')))
    {
        SectionRoute::EhFrame
    } else {
        SectionRoute::Place(placed)
    };
    Ok(SectionSemantics {
        input_name,
        warning_symbol,
        route,
    })
}

/// Per-section binning verdict from the parallel classification pass.
#[derive(Clone, Copy)]
pub enum SecClass {
    Dropped,
    Merge,
    EhFrame,
    Property,
    /// `.riscv.attributes`: consumed into one synthetic merged section.
    RiscvAttrs,
    /// Placed in the file-local chunk `chunk` at `rel` bytes past its base.
    /// `rel` is u32 — one FILE's sections of one output name summing past
    /// 4GiB is rejected at pack time with a clear error — which keeps the
    /// per-section entry at 8 bytes instead of 16 (~300k sections on a
    /// mold-scale link; every fresh table page is a fault on the
    /// THP-less machines this linker targets).
    Normal {
        chunk: ChunkId,
        rel: u32,
    },
}

/// One file's contribution to one output section: every same-named placed
/// section of the file, laid out relative to a base the serial fold aligns
/// to `align` (the members' max, so member-level `align_up`s stay exact).
#[derive(Clone, Copy)]
pub struct Chunk<'link> {
    pub name: &'link [u8],
    /// The script input spec that claimed these sections; `ORPHAN` when
    /// no script did. Chunks split on it so one output section's
    /// contributions can be replayed in the script's order.
    pub rank: ContribRank,
    /// sh_flags of the file's first contributor (creation flags for get_sec).
    pub first_flags: u64,
    /// OR of SHF_WRITE|SHF_EXECINSTR over all contributors.
    pub wx: u64,
    pub sh_type: u32,
    pub size: u64,
    pub align: u64,
}

/// Fixed-capacity chunk list: files contribute to a handful of output names,
/// so an inline array covers virtually every object without a heap Vec per
/// file; the occasional exotic file spills to a Vec.
/// The inline slots are `MaybeUninit`: only `..n` is ever read, and stamping
/// an EMPTY template into all 8 slots (~450 bytes) at construction — plus
/// copying it again when the parent `FileBin` moves into the arena — showed
/// up as a per-file memcpy on the profile.
#[expect(
    clippy::large_enum_variant,
    reason = "inline storage avoids a measured heap allocation and copy for nearly every input file"
)]
pub enum Chunks<'link> {
    Inline([std::mem::MaybeUninit<Chunk<'link>>; Chunks::INLINE], usize),
    Spilled(Vec<Chunk<'link>>),
}

impl<'link> Chunks<'link> {
    const INLINE: usize = 8;

    fn new() -> Self {
        Chunks::Inline([const { std::mem::MaybeUninit::uninit() }; Self::INLINE], 0)
    }

    pub fn as_slice(&self) -> &[Chunk<'link>] {
        match self {
            // SAFETY: `push` initialized every slot below `n`.
            Chunks::Inline(arr, n) => unsafe { assume_init_prefix(arr, *n) },
            Chunks::Spilled(v) => v,
        }
    }

    pub fn as_mut_slice(&mut self) -> &mut [Chunk<'link>] {
        match self {
            // SAFETY: `push` initialized every slot below `n`.
            Chunks::Inline(arr, n) => unsafe { assume_init_prefix_mut(arr, *n) },
            Chunks::Spilled(v) => v,
        }
    }

    fn push(&mut self, c: Chunk<'link>) -> usize {
        match self {
            Chunks::Inline(arr, n) => {
                if *n < Self::INLINE {
                    arr[*n].write(c);
                    *n += 1;
                    return *n - 1;
                }
                // SAFETY: all `INLINE` slots are initialized (`n` is full).
                let full = unsafe { assume_init_prefix(arr, *n) };
                let mut v = Vec::with_capacity(Self::INLINE * 2);
                v.extend_from_slice(full);
                v.push(c);
                let idx = v.len() - 1;
                *self = Chunks::Spilled(v);
                idx
            }
            Chunks::Spilled(v) => {
                v.push(c);
                v.len() - 1
            }
        }
    }
}

/// Pre-computed per-file classification (pass A of parallel binning),
/// produced OUTSIDE layout so it can overlap symbol resolution: classify
/// reads only the parsed sections, the comdat masks, and --strip-debug —
/// nothing resolution computes. Valid for exactly one bin_sections call
/// with empty deletions and the same discard masks (gc-sections and riscv
/// relaxation both invalidate it; callers pass None there).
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
    strip_debug: bool,
    script: Option<&bald_script_sections::Sections>,
) -> Result<Option<PreClass<'link>>> {
    let total_sections: usize = files.iter().map(|o| o.sections.len()).sum();
    if !bald_performance_policy::merge::PRODUCTION.parallel_bin(total_sections) {
        return Ok(None);
    }
    let per_file = par_collect_ok(files.par_iter().enumerate().map(|(fi, obj)| {
        prepass_file(storage, obj, discarded[fi].as_deref(), strip_debug, script)
    }))?;
    Ok(Some(PreClass { per_file }))
}

/// The name-heavy half of classify: decide each section's PreSec. Reads
/// only the parsed object, the COMDAT mask, and --strip-debug.
fn prepass_file<'link>(
    storage: &'link LinkStorage,
    obj: &ObjectFile<'link>,
    comdat_mask: Option<&[bool]>,
    strip_debug: bool,
    script: Option<&bald_script_sections::Sections>,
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
        let semantics = classify_section(storage, obj, shndx, strip_debug, false, script)?;
        let in_name = semantics.input_name;
        if let Some(symbol) = semantics.warning_symbol {
            warning_secs.push((
                SectionId::from_usize_unchecked(shndx),
                LinkWarning {
                    symbol,
                    text: obj.section_bytes(shndx)?,
                },
            ));
        }
        let class = match semantics.route {
            SectionRoute::Dropped => {
                if in_name == b".note.GNU-stack" && shdr.sh_flags & SHF_EXECINSTR != 0 {
                    stack_exec = true;
                }
                continue;
            }
            SectionRoute::Merge => PreSec::Merge,
            SectionRoute::Property => PreSec::Property,
            SectionRoute::RiscvAttrs => PreSec::RiscvAttrs,
            SectionRoute::EhFrame => PreSec::EhFrame,
            SectionRoute::Place(placed) => {
                let (oname, rank) = match placed {
                    Some(bald_script_sections::Place::Into { name, rank, .. }) => (
                        retain_script_name(storage, &mut script_names, name),
                        ContribRank::named(rank)?,
                    ),
                    _ => (output_name_from(obj.name, in_name), ContribRank::ORPHAN),
                };
                // Under a script the priority sort does not run: the script's
                // own SORT_BY_INIT_PRIORITY is what orders these.
                if script.is_none() && (oname == b".init_array" || oname == b".fini_array") {
                    priority_secs.push(SectionId::from_usize_unchecked(shndx));
                }
                if shdr.sh_flags & SHF_LINK_ORDER != 0 {
                    link_order_secs.push(SectionId::from_usize_unchecked(shndx));
                }
                let ni = match onames
                    .iter()
                    .position(|n| (std::ptr::eq(n.0, oname) || n.0 == oname) && n.1 == rank)
                {
                    Some(i) => i,
                    None => {
                        onames.push((oname, rank));
                        onames.len() - 1
                    }
                };
                PreSec::Place(if ni >= PLACE_OVERFLOW as usize {
                    PLACE_OVERFLOW
                } else {
                    ni as u8
                })
            }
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
                        _ => (output_name_from(obj.name, in_name), ContribRank::ORPHAN),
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
                let ci =
                    match fb.chunks.as_slice().iter().position(|c| {
                        (std::ptr::eq(c.name, name) || c.name == name) && c.rank == rank
                    }) {
                        Some(ci) => ci,
                        None => fb.chunks.push(Chunk {
                            name,
                            rank,
                            first_flags: shdr.sh_flags,
                            wx: 0,
                            sh_type: shdr.sh_type,
                            size: 0,
                            align: 1,
                        }),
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
    reason = "the per-file worker intentionally receives eight independent narrow inputs"
)]
pub fn classify_file<'link>(
    storage: &'link LinkStorage,
    file: FileId,
    obj: &ObjectFile<'link>,
    comdat_mask: Option<&[bool]>,
    strip_debug: bool,
    deletions: &Deletions,
    incremental: bool,
    script: Option<&bald_script_sections::Sections>,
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
        let semantics = classify_section(storage, obj, shndx, strip_debug, false, script)?;
        let in_name = semantics.input_name;
        if let Some(symbol) = semantics.warning_symbol {
            warning_secs.push((
                SectionId::from_usize_unchecked(shndx),
                LinkWarning {
                    symbol,
                    text: obj.section_bytes(shndx)?,
                },
            ));
        }
        let placed = match semantics.route {
            SectionRoute::Dropped => {
                if in_name == b".note.GNU-stack" && shdr.sh_flags & SHF_EXECINSTR != 0 {
                    fb.stack_exec = true;
                }
                continue;
            }
            SectionRoute::Merge => {
                classes[shndx] = SecClass::Merge;
                merge_buf[merge_n] = SectionId::from_usize_unchecked(shndx);
                merge_n += 1;
                continue;
            }
            SectionRoute::Property => {
                classes[shndx] = SecClass::Property;
                special_buf[special_n] = SectionId::from_usize_unchecked(shndx);
                special_n += 1;
                continue;
            }
            SectionRoute::RiscvAttrs => {
                classes[shndx] = SecClass::RiscvAttrs;
                special_buf[special_n] = SectionId::from_usize_unchecked(shndx);
                special_n += 1;
                continue;
            }
            SectionRoute::EhFrame => {
                classes[shndx] = SecClass::EhFrame;
                fb.has_eh_frame = true;
                continue;
            }
            SectionRoute::Place(placed) => placed,
        };
        let (name, rank) = match placed {
            Some(bald_script_sections::Place::Into { name, rank, .. }) => (
                retain_script_name(storage, &mut script_names, name),
                ContribRank::named(rank)?,
            ),
            _ => (output_name_from(obj.name, in_name), ContribRank::ORPHAN),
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
        // Files contribute to a handful of output names; a linear scan beats
        // a hash map at this size.
        // Pointer identity first: `output_name` returns interned constants,
        // so repeat names in a file compare in two instructions.
        let ci = match fb
            .chunks
            .as_slice()
            .iter()
            .position(|c| (std::ptr::eq(c.name, name) || c.name == name) && c.rank == rank)
        {
            Some(ci) => ci,
            None => fb.chunks.push(Chunk {
                name,
                rank,
                first_flags: shdr.sh_flags,
                wx: 0,
                sh_type: shdr.sh_type,
                size: 0,
                align: 1,
            }),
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
