//! Parallel input-section classification and packing.
pub mod gnu_text;
use anyhow::{Context, Result, bail};
use bald_arithmetic::checked_align_up_pow2 as align_up;
use bald_elf_section_contracts::{Contract, ContractOptions, FileContracts, NameKind, contract};
use bald_elf_types::{SHF_ALLOC, SHF_EXECINSTR, SHF_LINK_ORDER, SHF_MERGE, SHF_TLS, SHF_WRITE, SHT_NOBITS};
use bald_input_policy::warnings::Sections as WarningSections;
use bald_input_storage::{LinkStorage, par_collect_ok};
use bald_input_types::{FileId, FileRef, InputSectionId, ObjectFile, SectionId};
use bald_layout_bin_chunks::ChunkId;
use bald_layout_bin_chunks::lookup::ChunkLookup;
use bald_layout_bin_chunks::names::{NameKey, NameLookup};
use bald_layout_bin_chunks::{Chunk, Chunks, PackedClass, SecClass};
use bald_layout_bin_names::{
    DebugOutput, OrphanNaming, SectionDisposition, classified_name, decompressed_debug_suffix,
    incremental_pad_eligible, incremental_slot, is_eh_frame_section, is_gnu_property_section,
    is_riscv_attributes_section, scripted_orphan_name, section_disposition_in,
};
use bald_layout_bin_script::ContribRank;
use bald_layout_placement::Deletions;
use bald_layout_types::LinkWarning;
use bald_merge_eligibility::is_mergeable;
use bald_parallel_write::{assume_init_prefix, prefetch_ahead, prefetch_read};
use bald_script_sections::Place;
use rayon::prelude::*;
/// Metadata omitted from final output without consulting section names.
#[inline(always)]
pub fn dropped_final_metadata(obj: &ObjectFile<'_>, index: usize, lld: bool) -> Result<bool> {
    Ok(bald_elf_section_contracts::empty_arm_exidx(obj, index) || excluded_final_metadata(obj, index, lld)?)
}

/// Final links consume AArch64 tag membership and cannot retain metadata
/// whose SHF_EXCLUDE anchor is removed. Partial links keep both inputs.
#[inline(always)]
pub fn excluded_final_metadata(obj: &ObjectFile<'_>, index: usize, lld: bool) -> Result<bool> {
    let section = &obj.sections[index];
    if section.sh_type == 0x7000_0007 && obj.e_machine == bald_elf_types::EM_AARCH64 {
        return Ok(true);
    }
    if section.sh_flags & SHF_LINK_ORDER == 0 {
        return Ok(false);
    }
    let Some(target) = obj.sections.get(section.sh_link as usize) else {
        return Ok(false);
    };
    if target.sh_flags & bald_elf_types::SHF_EXCLUDE == 0 {
        return Ok(false);
    }
    if lld {
        return Err(invalid_link_order(obj, index));
    }
    Ok(true)
}

#[cold]
#[inline(never)]
fn invalid_link_order(obj: &ObjectFile<'_>, index: usize) -> anyhow::Error {
    let section = &obj.sections[index];
    let target = &obj.sections[section.sh_link as usize];
    anyhow::anyhow!(
        "{}: SHF_LINK_ORDER section {} refers to excluded section {}",
        obj.name,
        String::from_utf8_lossy(obj.section_name(section)),
        String::from_utf8_lossy(obj.section_name(target))
    )
}

/// Where a script sends a section; ld's `/DISCARD/` takes its link-order sections too.
#[inline(always)]
pub fn script_placement<'a, const COMMON: bool>(
    script: Option<&'a bald_script_sections::Sections>,
    obj: &ObjectFile<'_>,
    index: usize,
    name: &[u8],
) -> Result<Option<Place<'a>>> {
    bald_layout_input_placement::place::<COMMON>(script, obj, index, name)
}

/// Precomputed per-file classification (pass A), outside layout so it overlaps resolution.
/// Reads parsed sections, COMDAT masks and --strip-debug, not resolution results.
/// Valid for one bin_sections call with empty deletions and unchanged masks.
/// GC and RISC-V relaxation invalidate it (callers pass None).
/// Code-only relaxation re-binning reuses a clone; packing applies deletions.
#[derive(Clone)]
pub struct PreClass<'link> {
    pub naming: OrphanNaming,
    pub per_file: Vec<PreFile<'link>>,
}

impl PreClass<'_> {
    /// Whether the pre-pass already proved `validate_lld` passes for these
    /// options: every file settled, and the files agree. The pre-pass saw
    /// only COMDAT masks, a subset of any later discard mask, and removing
    /// contributors cannot create a disagreement.
    pub fn contracts_agree(&self, naming: OrphanNaming) -> bool {
        let same = |a: OrphanNaming| {
            (a.lld, a.relocatable, a.keep_text_prefix, a.merge_sections)
                == (naming.lld, naming.relocatable, naming.keep_text_prefix, naming.merge_sections)
        };
        if !naming.lld || !same(self.naming) {
            return false;
        }
        let Some(files) = self.per_file.iter().map(|file| file.contracts).collect::<Option<Vec<_>>>() else {
            return false;
        };
        bald_elf_section_contracts::agree(&files)
    }
}

/// One file's name-heavy classification. `active` is the compact stream of
/// (section index, class) records which survived the classification pre-pass.
/// No dense table is needed: every consumer walks only this stream.
#[derive(Clone, Copy)]
pub struct PreFile<'link> {
    pub active: ActiveSet<'link>,
    stack_exec: bool,
    /// Distinct (output name, script spec rank) pairs of this file, in
    /// first-use order; `PreSec::Place` entries index it. Without a script
    /// every rank is `ORPHAN` and this is just the names.
    pub names: &'link [(&'link [u8], ContribRank)],
    /// Init/fini-array contributors. GC pins these sections by name, so a
    /// list built before the mark remains valid afterwards.
    priority_secs: &'link [SectionId],
    /// SHF_LINK_ORDER sections (see `FileBin::link_order_secs`).
    link_order_secs: &'link [SectionId],
    /// GNU warning records found in the same section-name walk. The section
    /// identity lets the later pack step apply any GC-expanded discard mask.
    warning_secs: &'link [(SectionId, LinkWarning<'link>)],
    /// `-z keep-text-section-prefix`, for names the pack step recomputes.
    naming: OrphanNaming,
    /// LLD links without a script: this file's section contracts under the
    /// COMDAT masks, gathered while the walk had each header and name in
    /// cache. `None` when unsettled or not gathered.
    contracts: Option<&'link [NameKind<'link>]>,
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
    const PACKED_PLACE_MAX: u8 = bald_layout_bin_chunks::names::PACKED_PLACE_MAX;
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
    /// Section index of the `position`th active section.
    #[inline]
    pub fn section_at(&self, position: usize) -> Option<usize> {
        match self {
            ActiveSet::Packed(words) => words.get(position).map(|&word| (word >> 8) as usize),
            ActiveSet::Wide(words) => words.get(position).map(|&word| (word >> 8) as usize),
        }
    }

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
const PLACE_OVERFLOW: u8 = u8::MAX;

fn retain_script_name<'script, 'link>(
    storage: &'link LinkStorage,
    retained: &mut rustc_hash::FxHashMap<&'script [u8], &'link [u8]>,
    name: &'script [u8],
) -> &'link [u8] {
    if let Some(&retained) = retained.get(name) {
        return retained;
    }
    let copy = storage.with_arena(|arena| arena.aligned_copy(name));
    retained.insert(name, copy);
    copy
}

/// Run the name-heavy classification pre-pass ahead of time (parallel per
/// file). ICF can require the prescan even below the parallel-binning cutoff.
pub fn classify_all<'link>(
    storage: &'link LinkStorage,
    files: &[FileRef<'link>],
    discarded: &[Option<Vec<bool>>],
    strip_debug: DebugOutput,
    (script, fragment): (Option<&bald_script_sections::Sections>, Option<&bald_script_sections::Sections>),
    naming: OrphanNaming,
    force: bool,
) -> Result<Option<PreClass<'link>>> {
    let total_sections: usize = files.iter().map(|o| o.sections.len()).sum();
    if !force && !bald_performance_policy::merge::PRODUCTION.parallel_bin(total_sections) {
        return Ok(None);
    }
    let per_file = par_collect_ok(files.par_iter().enumerate().map(|(fi, obj)| {
        let discarded = discarded[fi].as_deref();
        prepass_file(storage, obj, discarded, strip_debug, (script, fragment), naming)
    }))?;
    Ok(Some(PreClass { per_file, naming }))
}

/// The name-heavy half of classify: decide each section's PreSec. Reads
/// only the parsed object, the COMDAT mask, and --strip-debug.
fn prepass_file<'link>(
    storage: &'link LinkStorage,
    obj: &ObjectFile<'link>,
    comdat_mask: Option<&[bool]>,
    strip_debug: DebugOutput,
    (script, fragment): (Option<&bald_script_sections::Sections>, Option<&bald_script_sections::Sections>),
    naming: OrphanNaming,
) -> Result<PreFile<'link>> {
    if obj.common_storage.is_some() {
        prepass_file_impl::<true>(storage, obj, comdat_mask, strip_debug, (script, fragment), naming)
    } else {
        prepass_file_impl::<false>(storage, obj, comdat_mask, strip_debug, (script, fragment), naming)
    }
}

fn prepass_file_impl<'link, const COMMON: bool>(
    storage: &'link LinkStorage,
    obj: &ObjectFile<'link>,
    comdat_mask: Option<&[bool]>,
    strip_debug: DebugOutput,
    (script, fragment): (Option<&bald_script_sections::Sections>, Option<&bald_script_sections::Sections>),
    naming: OrphanNaming,
) -> Result<PreFile<'link>> {
    const PACKED_SECTION_LIMIT: usize = 1 << 24;
    enum ActiveBuffer<'a> {
        Packed(&'a mut [std::mem::MaybeUninit<u32>]),
        Wide(&'a mut [std::mem::MaybeUninit<u64>]),
    }
    impl ActiveBuffer<'_> {
        fn push(&mut self, active_n: &mut usize, shndx: usize, class: PreSec) {
            let code = class.packed();
            match self {
                ActiveBuffer::Packed(buf) => _ = buf[*active_n].write(((shndx as u32) << 8) | code as u32),
                ActiveBuffer::Wide(buf) => _ = buf[*active_n].write(((shndx as u64) << 8) | code as u64),
            }
            *active_n += 1;
        }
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
    let mut script_names = rustc_hash::FxHashMap::default();
    let ahead_on = prefetch_ahead();
    // Script names do not live for the link; those links validate later.
    let mut contracts = (naming.lld && script.is_none()).then(FileContracts::default);
    let contract_options = ContractOptions {
        script: None,
        relocatable: naming.relocatable,
        keep_text_prefix: naming.keep_text_prefix,
        merge_sections: naming.merge_sections,
    };
    // Parse-time hints decide ordinary sections without their headers.
    let hints = (naming.lld && script.is_none() && !naming.relocatable && obj.place_hints.len() == obj.sections.len())
        .then_some(obj.place_hints)
        .filter(|_| storage.section_hinter().is_some_and(|(keep, _)| *keep == naming.keep_text_prefix));
    let walk = Walk { storage, strip_debug, naming, script, fragment };
    let unhinted = |shndx: usize| hints.is_none_or(|hints| hints.get(shndx).is_none_or(|&hint| hint == 0));
    for (shndx, shdr) in obj.sections.iter().enumerate() {
        // The parse touched these headers and names long ago: fetch the
        // header 16 sections ahead and, once it is cached, the name 8 ahead.
        // COMDAT losers' and hinted sections' headers are never read.
        if ahead_on
            && let Some(ahead) = obj.sections.get(shndx + 16)
            && !comdat_mask.is_some_and(|m| m[shndx + 16])
            && unhinted(shndx + 16)
        {
            prefetch_read(ahead);
        }
        let discarded = comdat_mask.is_some_and(|m| m[shndx]);
        if let Some(hinted) =
            hints.and_then(|hints| bald_section_hints::Hinted::of(hints[shndx])).filter(|_| !discarded)
        {
            debug_assert!(hint_agrees(obj, shndx, hinted, (strip_debug, naming), contract_options));
            if let Some(contracts) = &mut contracts {
                contracts.add(Contract::Kind(hinted.output, bald_elf_section_contracts::plain_kind(hinted.tls)));
            }
            if hinted.placed(strip_debug) {
                let ni = oname_lookup.intern(&mut onames, hinted.output, ContribRank::ORPHAN);
                let place = PreSec::Place(if ni >= PLACE_OVERFLOW as usize { PLACE_OVERFLOW } else { ni as u8 });
                active_buf.push(&mut active_n, shndx, place);
            }
            continue;
        }
        if ahead_on
            && let Some(ahead) = obj.sections.get(shndx + 8)
            && obj.sec_class.get(shndx + 8).is_some_and(|class| class.named())
            && !comdat_mask.is_some_and(|m| m[shndx + 8])
            && unhinted(shndx + 8)
            && let Some(name) = obj.shstrtab.get(ahead.sh_name as usize)
        {
            prefetch_read(name);
        }
        if let Some(contracts) = &mut contracts {
            contracts.add(contract(obj, shndx, discarded, contract_options));
        }
        // These types are never placed, and their names are deliberately
        // left lazy by the parser. Test the structural verdict before asking
        // for a name; `.rela.*` alone mirrors ~12 MB of mangled names on W8.
        if !obj.sec_class[shndx].named() || bald_elf_section_contracts::empty_arm_exidx(obj, shndx) {
            continue;
        }
        if comdat_mask.is_some_and(|m| m[shndx]) {
            // Record an executable-stack marker even in the pathological
            // case where it is a COMDAT loser.
            // The flags gate makes real COMDAT data skip even this O(1)
            // cached-name lookup.
            // The measured name length rules out nearly every loser before
            // its header is read.
            const STACK: &[u8] = b".note.GNU-stack";
            if obj.sec_name_lens.get(shndx).is_none_or(|len| len.get().is_none_or(|len| len == STACK.len()))
                && shdr.sh_flags & SHF_EXECINSTR != 0
                && obj.section_name(shdr) == STACK
            {
                stack_exec = true;
            }
            continue;
        }
        let class = match walk.decide::<COMMON>(obj, shndx, &mut stack_exec, &mut script_names, &mut warning_secs)? {
            Decision::Skip => continue,
            Decision::Merge => PreSec::Merge,
            Decision::Property => PreSec::Property,
            Decision::RiscvAttrs => PreSec::RiscvAttrs,
            Decision::EhFrame => PreSec::EhFrame,
            Decision::Place { name: oname, rank, priority } => {
                if priority {
                    priority_secs.push(SectionId::from_usize_unchecked(shndx));
                }
                if shdr.sh_flags & SHF_LINK_ORDER != 0 {
                    link_order_secs.push(SectionId::from_usize_unchecked(shndx));
                }
                let ni = oname_lookup.intern(&mut onames, oname, rank);
                PreSec::Place(if ni >= PLACE_OVERFLOW as usize { PLACE_OVERFLOW } else { ni as u8 })
            }
        };
        active_buf.push(&mut active_n, shndx, class);
    }
    let contracts = contracts.and_then(FileContracts::finish);
    let (names, link_order_secs, priority_secs, warning_secs, contracts) = storage.with_arena(|arena| {
        (
            &*arena.copy_slice(&onames),
            &*arena.copy_slice(&link_order_secs),
            &*arena.copy_slice(&priority_secs),
            &*arena.copy_slice(&warning_secs),
            contracts.map(|contracts| &*arena.copy_slice(&contracts)),
        )
    });
    let active = match active_buf {
        ActiveBuffer::Packed(buf) => ActiveSet::Packed(unsafe { assume_init_prefix(buf, active_n) }),
        ActiveBuffer::Wide(buf) => ActiveSet::Wide(unsafe { assume_init_prefix(buf, active_n) }),
    };
    Ok(PreFile { active, stack_exec, names, priority_secs, link_order_secs, warning_secs, naming, contracts })
}

/// The pre-pass's and serial walk's verdict on a named COMDAT survivor.
enum Decision<'link> {
    Skip,
    Merge,
    Property,
    RiscvAttrs,
    EhFrame,
    /// Placed whole under `name` at `rank`; `priority` sorts by init priority.
    Place {
        name: &'link [u8],
        rank: ContribRank,
        priority: bool,
    },
}

/// The inputs fixed for one file's walk.
#[derive(Clone, Copy)]
struct Walk<'script, 'link> {
    storage: &'link LinkStorage,
    strip_debug: DebugOutput,
    naming: OrphanNaming,
    script: Option<&'script bald_script_sections::Sections>,
    fragment: Option<&'script bald_script_sections::Sections>,
}

impl<'script, 'link> Walk<'script, 'link> {
    #[inline(always)]
    fn decide<const COMMON: bool>(
        self,
        obj: &ObjectFile<'link>,
        shndx: usize,
        stack_exec: &mut bool,
        script_names: &mut rustc_hash::FxHashMap<&'script [u8], &'link [u8]>,
        warning_secs: &mut Vec<(SectionId, LinkWarning<'link>)>,
    ) -> Result<Decision<'link>> {
        let Walk { storage, strip_debug, naming, script, fragment } = self;
        let shdr = &obj.sections[shndx];
        if excluded_final_metadata(obj, shndx, naming.lld)?
            || bald_elf_section_contracts::discard_build_id(obj, shndx, false)
        {
            return Ok(Decision::Skip);
        }
        let Some(in_name) =
            classified_name(storage, obj, shndx, strip_debug, stack_exec, (naming, script), warning_secs)?
        else {
            return Ok(Decision::Skip);
        };
        if naming.discarded(obj, in_name) {
            return Ok(Decision::Skip);
        }
        // Where a script sends this section, asked once. `/DISCARD/`
        // outranks every special case below it, and a section a spec claims
        // is placed whole rather than merge-deduplicated (see the serial
        // walk for why).
        let placed = script_placement::<COMMON>(script, obj, shndx, in_name)?;
        if placed == Some(Place::Discard) {
            return Ok(Decision::Skip);
        }
        let ordered = placed
            .is_none()
            .then(|| bald_layout_input_placement::ordering_fragment_name(fragment, obj, in_name, shdr.sh_flags))
            .flatten();
        let claimed = ordered.is_some() || matches!(placed, Some(bald_script_sections::Place::Into { .. }));
        // Under a replacing script, an orphan keeps its own name, which the
        // merge pipeline's built-in names would not: it is placed whole, as
        // the sections the script names are.
        Ok(
            if !claimed
                && naming.merge_sections
                && !naming.replacing_script
                && shdr.sh_flags & SHF_MERGE != 0
                && is_mergeable(shdr, obj.section_bytes(shndx)?, !obj.relas_for(shndx)?.is_empty())
            {
                Decision::Merge
            } else if is_gnu_property_section(in_name) {
                Decision::Property
            } else if is_riscv_attributes_section(in_name, obj.e_machine) {
                Decision::RiscvAttrs
            } else if is_eh_frame_section(in_name) {
                Decision::EhFrame
            } else {
                let (oname, rank) = match placed {
                    Some(bald_script_sections::Place::Into { name, rank, .. }) => {
                        (retain_script_name(storage, script_names, name), ContribRank::named(rank)?)
                    }
                    _ if ordered.is_some() => {
                        (retain_script_name(storage, script_names, ordered.unwrap()), ContribRank::ORPHAN)
                    }
                    _ => (
                        scripted_orphan_name(obj, in_name, shdr, naming),
                        gnu_text::rank(script.is_none(), naming.lld, in_name)?,
                    ),
                };
                // Replacing scripts own priority ordering. INSERT/LLD OVERWRITE
                // augmentation leaves unclaimed arrays under the built-in description.
                let priority = script.is_none_or(|script| !script.owns_init_priority())
                    && placed.is_none()
                    && (matches!(oname, b".init_array" | b".fini_array")
                        || naming.lld && matches!(oname, b".ctors" | b".dtors"));
                Decision::Place { name: oname, rank, priority }
            },
        )
    }
}

/// Whether the full classification decides `hinted`'s section as its hint.
fn hint_agrees(
    obj: &ObjectFile<'_>,
    shndx: usize,
    hinted: bald_section_hints::Hinted,
    (debug, naming): (DebugOutput, OrphanNaming),
    options: ContractOptions<'_>,
) -> bool {
    let (shdr, name) = (&obj.sections[shndx], obj.section_name(&obj.sections[shndx]));
    let contract = matches!(contract(obj, shndx, false, options), Contract::Kind(output, kind)
        if output == hinted.output && kind == bald_elf_section_contracts::plain_kind(hinted.tls));
    let placed = matches!(
        section_disposition_in(shdr, name, debug, WarningSections::for_input(true, true)),
        SectionDisposition::Placed
    );
    contract
        && placed == hinted.placed(debug)
        && obj.sec_class[shndx].named()
        && !excluded_final_metadata(obj, shndx, true).unwrap_or(true)
        && !bald_elf_section_contracts::discard_build_id(obj, shndx, false)
        && scripted_orphan_name(obj, name, shdr, naming) == hinted.output
        && shdr.sh_flags & (SHF_MERGE | SHF_LINK_ORDER) == 0
        && !is_eh_frame_section(name)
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
    (script, fragment): (Option<&bald_script_sections::Sections>, Option<&bald_script_sections::Sections>),
    pre: PreFile<'link>,
    comdat_mask: Option<&[bool]>,
    deletions: &Deletions,
    incremental: bool,
) -> Result<&'link mut FileBin<'link>> {
    let PreFile { active, stack_exec, names, priority_secs, link_order_secs, warning_secs, naming, contracts: _ } = pre;
    let (classes, fb, merge_buf, special_buf) = storage.with_arena(|arena| {
        let classes = arena.slice_zeroed::<PackedClass>(obj.sections.len());
        let fb = unsafe {
            arena.boxed_borrowed(FileBin {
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
            })
        };
        let merge_buf = arena.slice_zeroed::<SectionId>(obj.sections.len());
        let special_buf = arena.slice_zeroed::<SectionId>(obj.sections.len());
        (classes, fb, merge_buf, special_buf)
    });
    let mut merge_n = 0usize;
    let mut special_n = 0usize;
    let mut chunk_lookup = ChunkLookup::new(naming.lld, script.is_none());
    let ahead_on = prefetch_ahead();
    for (position, (shndx, p)) in active.iter().enumerate() {
        if ahead_on && let Some(ahead) = active.section_at(position + 8) {
            for header in obj.sections.get(ahead..).unwrap_or_default().iter().take(2) {
                prefetch_read(header);
            }
        }
        if comdat_mask.is_some_and(|m| m[shndx]) {
            continue; // gc-sections addition; classes[shndx] stays Dropped
        }
        match p {
            PreSec::Merge => {
                classes[shndx] = PackedClass::new(SecClass::Merge);
                merge_buf[merge_n] = SectionId::from_usize_unchecked(shndx);
                merge_n += 1;
            }
            PreSec::Property => {
                classes[shndx] = PackedClass::new(SecClass::Property);
                special_buf[special_n] = SectionId::from_usize_unchecked(shndx);
                special_n += 1;
            }
            PreSec::RiscvAttrs => {
                classes[shndx] = PackedClass::new(SecClass::RiscvAttrs);
                special_buf[special_n] = SectionId::from_usize_unchecked(shndx);
                special_n += 1;
            }
            PreSec::EhFrame => {
                classes[shndx] = PackedClass::new(SecClass::EhFrame);
                fb.has_eh_frame = true;
            }
            PreSec::Place(ni) => {
                let (name, rank) = if ni == PLACE_OVERFLOW {
                    let raw = obj.section_name(&obj.sections[shndx]);
                    let in_name = match decompressed_debug_suffix(obj, shndx, raw) {
                        Some(suffix) => storage.retain([b".debug_", suffix].concat()).as_slice(),
                        None => raw,
                    };
                    match script.and_then(|sc| {
                        bald_layout_bin_names::script_place::<true>(sc, obj, in_name, obj.sections[shndx].sh_flags)
                    }) {
                        Some(bald_script_sections::Place::Into { name, rank, .. }) => {
                            (storage.with_arena(|arena| arena.aligned_copy(name)), ContribRank::named(rank)?)
                        }
                        _ if bald_layout_input_placement::ordering_fragment_name(
                            fragment,
                            obj,
                            in_name,
                            obj.sections[shndx].sh_flags,
                        )
                        .is_some() =>
                        {
                            (
                                storage
                                    .retain(
                                        bald_layout_input_placement::ordering_fragment_name(
                                            fragment,
                                            obj,
                                            in_name,
                                            obj.sections[shndx].sh_flags,
                                        )
                                        .unwrap()
                                        .to_vec(),
                                    )
                                    .as_slice(),
                                ContribRank::ORPHAN,
                            )
                        }
                        _ => (
                            scripted_orphan_name(obj, in_name, &obj.sections[shndx], naming),
                            gnu_text::rank(script.is_none(), naming.lld, in_name)?,
                        ),
                    }
                } else {
                    names[ni as usize]
                };
                classes[shndx] = pack_section(
                    &mut fb.chunks,
                    &mut chunk_lookup,
                    obj,
                    InputSectionId::new(file, SectionId::from_usize_unchecked(shndx)),
                    (name, rank),
                    deletions,
                    incremental,
                )?;
            }
        }
    }
    fb.classes = classes;
    fb.merge_secs = &merge_buf[..merge_n];
    fb.special_secs = &special_buf[..special_n];
    Ok(fb)
}

pub struct FileBin<'link> {
    pub classes: &'link [PackedClass],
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
    (script, fragment): (Option<&bald_script_sections::Sections>, Option<&bald_script_sections::Sections>),
    naming: OrphanNaming,
) -> Result<&'link mut FileBin<'link>> {
    if obj.common_storage.is_some() {
        classify_file_impl::<true>(
            storage,
            file,
            obj,
            comdat_mask,
            strip_debug,
            deletions,
            incremental,
            (script, fragment),
            naming,
        )
    } else {
        classify_file_impl::<false>(
            storage,
            file,
            obj,
            comdat_mask,
            strip_debug,
            deletions,
            incremental,
            (script, fragment),
            naming,
        )
    }
}

#[expect(clippy::too_many_arguments, reason = "same inputs as the per-file dispatcher")]
fn classify_file_impl<'link, const COMMON: bool>(
    storage: &'link LinkStorage,
    file: FileId,
    obj: &ObjectFile<'link>,
    comdat_mask: Option<&[bool]>,
    strip_debug: DebugOutput,
    deletions: &Deletions,
    incremental: bool,
    (script, fragment): (Option<&bald_script_sections::Sections>, Option<&bald_script_sections::Sections>),
    naming: OrphanNaming,
) -> Result<&'link mut FileBin<'link>> {
    let (classes, fb, merge_buf, special_buf) = storage.with_arena(|arena| {
        let classes = arena.slice_zeroed::<PackedClass>(obj.sections.len());
        let fb = unsafe {
            arena.boxed_borrowed(FileBin {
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
            })
        };
        let merge_buf = arena.slice_zeroed::<SectionId>(obj.sections.len());
        let special_buf = arena.slice_zeroed::<SectionId>(obj.sections.len());
        (classes, fb, merge_buf, special_buf)
    });
    let mut script_names = rustc_hash::FxHashMap::default();
    let mut merge_n = 0usize;
    let mut special_n = 0usize;
    let mut priority_secs: Vec<SectionId> = Vec::new();
    let mut link_order_secs: Vec<SectionId> = Vec::new();
    let mut warning_secs: Vec<(SectionId, LinkWarning<'link>)> = Vec::new();
    let mut chunk_lookup = ChunkLookup::new(naming.lld, script.is_none());
    let walk = Walk { storage, strip_debug, naming, script, fragment };
    for (shndx, shdr) in obj.sections.iter().enumerate() {
        if !obj.sec_class[shndx].named() || bald_elf_section_contracts::empty_arm_exidx(obj, shndx) {
            continue;
        }
        if comdat_mask.is_some_and(|m| m[shndx]) {
            if shdr.sh_flags & SHF_EXECINSTR != 0 && obj.section_name(shdr) == b".note.GNU-stack" {
                fb.stack_exec = true;
            }
            continue;
        }
        let decision = walk.decide::<COMMON>(obj, shndx, &mut fb.stack_exec, &mut script_names, &mut warning_secs)?;
        let (name, rank) = match decision {
            Decision::Skip => continue,
            Decision::Merge => {
                classes[shndx] = PackedClass::new(SecClass::Merge);
                merge_buf[merge_n] = SectionId::from_usize_unchecked(shndx);
                merge_n += 1;
                continue;
            }
            Decision::Property | Decision::RiscvAttrs => {
                let class =
                    if matches!(decision, Decision::Property) { SecClass::Property } else { SecClass::RiscvAttrs };
                classes[shndx] = PackedClass::new(class);
                special_buf[special_n] = SectionId::from_usize_unchecked(shndx);
                special_n += 1;
                continue;
            }
            Decision::EhFrame => {
                classes[shndx] = PackedClass::new(SecClass::EhFrame);
                fb.has_eh_frame = true;
                continue;
            }
            Decision::Place { name, rank, priority } => {
                if priority {
                    priority_secs.push(SectionId::from_usize_unchecked(shndx));
                }
                (name, rank)
            }
        };
        if shdr.sh_flags & SHF_LINK_ORDER != 0 {
            link_order_secs.push(SectionId::from_usize_unchecked(shndx));
        }
        classes[shndx] = pack_section(
            &mut fb.chunks,
            &mut chunk_lookup,
            obj,
            InputSectionId::new(file, SectionId::from_usize_unchecked(shndx)),
            (name, rank),
            deletions,
            incremental,
        )?;
    }
    fb.classes = classes;
    fb.merge_secs = &merge_buf[..merge_n];
    fb.special_secs = &special_buf[..special_n];
    storage.with_arena(|arena| {
        fb.priority_secs = arena.copy_slice(&priority_secs);
        fb.warning_secs = arena.copy_slice(&warning_secs);
        fb.link_order_secs = arena.copy_slice(&link_order_secs);
    });
    Ok(fb)
}

/// Lay one placed section out in its file's chunk for `(name, rank)`.
#[inline(always)]
fn pack_section<'link>(
    chunks: &mut Chunks<'link>,
    lookup: &mut ChunkLookup<'link>,
    obj: &ObjectFile<'link>,
    section: InputSectionId,
    (name, rank): NameKey<'link>,
    deletions: &Deletions,
    incremental: bool,
) -> Result<PackedClass> {
    let shndx = section.section().index();
    let shdr = &obj.sections[shndx];
    let (sec_size, align) = obj.section_geometry(shndx);
    let sec_size = sec_size - deletions.total(section);
    if !align.is_power_of_two() {
        bail!("{}: section alignment {} is not a power of two", obj.name, align);
    }
    let ci = match lookup.find(chunks, name, rank, shdr.sh_type, shdr.sh_flags) {
        Some(ci) => ci,
        None if let Some(ci) = lookup.find_default(chunks, name, rank, shdr.sh_type, shdr.sh_flags) => ci,
        None => {
            let ci = chunks.push(Chunk {
                name,
                rank,
                first_flags: shdr.sh_flags,
                wx: 0,
                sh_type: shdr.sh_type,
                size: 0,
                align: 1,
            });
            lookup.inserted(chunks, ci, shndx + 1, obj.sections.len());
            ci
        }
    };
    let c = &mut chunks.as_mut_slice()[ci];
    c.wx |= shdr.sh_flags & (SHF_ALLOC | SHF_WRITE | SHF_EXECINSTR | SHF_TLS);
    if obj.e_machine == bald_elf_types::EM_X86_64 {
        c.wx |= shdr.sh_flags & 0x1000_0000;
    }
    if c.sh_type == SHT_NOBITS && shdr.sh_type != SHT_NOBITS {
        c.sh_type = shdr.sh_type;
    }
    c.align = c.align.max(align);
    c.size = align_up(c.size, align).context("input section alignment overflows u64")?;
    if c.size > u32::MAX as u64 {
        return Err(bald_error::unsupported(format!(
            "{}: sections named {} exceed 4GiB in one object",
            obj.name,
            String::from_utf8_lossy(c.name)
        )));
    }
    if ci >= PackedClass::MAX_CHUNKS {
        return Err(bald_error::unsupported(format!("{}: too many distinct output sections in one object", obj.name)));
    }
    let class = PackedClass::new(SecClass::Normal { chunk: ChunkId::from_usize_unchecked(ci), rel: c.size as u32 });
    let advance = if incremental && incremental_pad_eligible(shdr.sh_type, shdr.sh_flags, name) {
        incremental_slot(sec_size)
    } else {
        sec_size
    };
    c.size = c.size.checked_add(advance).context("input section size overflows u64")?;
    Ok(class)
}

/// Per file: which sections packing will place (not `DROPPED`).
pub fn placed_sections(files: &[FileRef<'_>], discarded: &[Option<Vec<bool>>], pre: &PreClass<'_>) -> Vec<Vec<bool>> {
    files
        .par_iter()
        .enumerate()
        .map(|(fi, obj)| {
            let mut placed = vec![false; obj.sections.len()];
            let mask = discarded[fi].as_deref();
            for (shndx, class) in pre.per_file[fi].active.iter() {
                placed[shndx] = !mask.is_some_and(|mask| mask[shndx])
                    && matches!(class, PreSec::Merge | PreSec::EhFrame | PreSec::Place(_));
            }
            placed
        })
        .collect()
}
