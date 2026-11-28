use anyhow::Result;
use bald_args_diagnostics::Diagnostics;
use bald_eh_frame_read::Endian;
use bald_eh_frame_read::augmentation::{AugmentationScan, fde_encoding};
use bald_error::implementation::anyhow_context_message as context_error;
use bald_error::implementation::{integer_context as integer, literal, message, missing, missing_message};
use bald_got_types::GotTarget;
use bald_input_types::{FileId, FileRef, InputSectionId, ObjectFile, SymbolId};
use bald_layout_placement::{DROPPED, EH_FRAME_SEC, Placement};
use bald_layout_script_types::{EhFrameFragmentId, EhFrames, Frag, FragKind};
use bald_parallel_write::prefetch_read;
use bald_reloc_records::Relocations;
use bald_resolve_types::Resolution;
use rayon::prelude::*;
use rustc_hash::FxHashMap;
use std::collections::hash_map::Entry;
const DW_EH_PE_ABSPTR: u8 = 0x00;
const DW_EH_PE_UDATA2: u8 = 0x02;
const DW_EH_PE_UDATA4: u8 = 0x03;
const DW_EH_PE_UDATA8: u8 = 0x04;
const DW_EH_PE_SIGNED: u8 = 0x08;
const DW_EH_PE_SDATA2: u8 = 0x0a;
const DW_EH_PE_SDATA4: u8 = 0x0b;
const DW_EH_PE_SDATA8: u8 = 0x0c;
const DW_EH_PE_PCREL: u8 = 0x10;
const DW_EH_PE_OMIT: u8 = 0xff;
/// Key identifying a CIE up to relocation: raw bytes plus resolved
/// relocation targets (e.g. the personality routine reference).
#[derive(PartialEq, Eq, Hash)]
struct CieKey<'link> {
    bytes: &'link [u8],
    opaque: Option<InputSectionId>,
    relocs: Vec<(u64, GotTarget, i64)>,
}
fn cie_fragment(_key: &CieKey<'_>, rec: &Rec) -> Result<FragKind> {
    let relative_at = if rec.kind == RecKind::RelativeCie { u32::MAX } else { 0 };
    Ok(FragKind::Cie { relative_at })
}
/// One parsed record, in input order. Everything here is derivable from the
/// section alone; anything needing cross-section state (CIE dedup, fragment
/// index, output offset) is left to the fold in `collect`.
///
/// Kept to 16 bytes and free of owned allocations: there is one of these per
/// input record. CIE dedup keys live in a separate per-section list.
struct Rec {
    in_off: u32,
    len: u32,
    /// Index into the sparse CIE-key array: this CIE, or an FDE's owner.
    payload: u32,
    /// FDE pointer encoding, parsed once at its CIE.
    pc_enc: u8,
    kind: RecKind,
}
const _: [(); 16] = [(); std::mem::size_of::<Rec>()];
#[derive(Clone, Copy, PartialEq, Eq)]
enum RecKind {
    Fde,
    Cie,
    /// A CIE whose FDEs' absolute pointers are converted to PC-relative.
    RelativeCie,
}
impl Rec {
    #[inline(always)]
    fn is_cie(&self) -> bool {
        self.kind != RecKind::Fde
    }
}
/// What parsing one section found, folded over every section.
#[derive(Clone, Copy, Default)]
struct Found {
    /// Its relocations were out of order and had to be sorted.
    unsorted: bool,
    /// Input CFI, counted before pruning.
    cfi: bool,
    /// A CIE whose FDE pointers are converted to PC-relative.
    relative: bool,
    /// Unparsable, kept whole as GNU ld does.
    opaque: bool,
    /// A kept FDE describes an empty section (see `aliased_fdes`).
    empty_target: bool,
}
/// Records parse per section in parallel; CIE dedup, fragment order and
/// output offsets fold serially in input order, so the result matches a
/// sequential walk.
pub fn collect<'link>(
    diagnostics: &Diagnostics,
    files: &[FileRef<'link>],
    resolution: &Resolution<'link>,
    placements: &[&'link mut [Placement]],
) -> Result<EhFrames> {
    collect_with_policy(diagnostics, files, resolution, placements, Default::default())
}
pub fn collect_with_policy<'link>(
    diagnostics: &Diagnostics,
    files: &[FileRef<'link>],
    resolution: &Resolution<'link>,
    placements: &[&'link mut [Placement]],
    policy: bald_eh_frame_policy::Policy,
) -> Result<EhFrames> {
    let sections: Vec<InputSectionId> = bald_parallel_write::par_flatten(
        placements
            .par_iter()
            .enumerate()
            .map(|(file_idx, pl)| {
                pl.iter()
                    .enumerate()
                    .filter(|(_, placement)| placement.out_sec == EH_FRAME_SEC)
                    .map(|(shndx, _)| InputSectionId::from_usize_unchecked(file_idx, shndx))
                    .collect()
            })
            .collect(),
    );
    // LLD's `.eh_frame_hdr` reserves a row for every FDE and its writer drops
    // repeated addresses, so it needs no layout proof of distinct addresses:
    // only GNU tables track their FDE coordinates while parsing.
    let track = policy.header && !policy.lld;
    let parsed: Vec<Result<Parsed<'link>>> = sections
        .par_iter()
        .map(|&section| {
            let obj = &files[section.file().index()];
            let parsed = if track {
                parse_section::<true>(files, resolution, placements, section, obj, policy)
            } else {
                parse_section::<false>(files, resolution, placements, section, obj, policy)
            };
            match parsed {
                Err(_) if !policy.lld => {
                    if policy.header {
                        diagnostics.warn(format_args!(
                            "error in {}(.eh_frame); no .eh_frame_hdr table will be created",
                            obj.name
                        ));
                    }
                    let bytes = obj.section_bytes(section.section().index())?;
                    Ok((
                        vec![Rec {
                            in_off: 0,
                            len: u32::try_from(bytes.len())?,
                            payload: 0,
                            pc_enc: 0,
                            kind: RecKind::Cie,
                        }],
                        vec![CieKey { bytes, relocs: Vec::new(), opaque: Some(section) }],
                        Found { opaque: true, ..Found::default() },
                        None,
                    ))
                }
                other => other.map_err(|e| context_error(e, format!("{}: bad .eh_frame", obj.name))),
            }
        })
        .collect();
    let parsed = parsed.into_iter().collect::<Result<Vec<_>>>()?;
    let unsorted = (sections.iter().zip(&parsed))
        .filter(|(_, (_, _, found, _))| found.unsorted)
        .map(|(&section, _)| section)
        .collect();
    let mut header = track.then(Box::<bald_eh_frame_policy::HeaderPlanBuilder>::default);
    let mut input = Found::default();
    let parsed: Vec<_> = parsed
        .into_iter()
        .map(|(recs, keys, found, proof)| {
            input.cfi |= found.cfi;
            input.relative |= found.relative;
            input.opaque |= found.opaque;
            input.empty_target |= found.empty_target;
            if let Some(proof) = proof {
                header.as_mut().unwrap().append((*proof).finish());
            }
            (recs, keys)
        })
        .collect();
    let records: usize = parsed.iter().map(|(recs, _)| recs.len()).sum();
    let mut eh = if !bald_performance_policy::unwind::PRODUCTION.parallel_fragments(records) {
        collect_serial(&sections, parsed)?
    } else {
        collect_parallel(&sections, parsed)?
    };
    if eh.size == 0
        && sections
            .iter()
            .any(|s| files[s.file().index()].section_bytes(s.section().index()).is_ok_and(|b| b.starts_with(&[0; 4])))
    {
        eh.size = 4;
    }
    eh.input_align_power = sections
        .iter()
        .map(|section| {
            files[section.file().index()].sections[section.section().index()].sh_addralign.max(1).trailing_zeros() as u8
        })
        .max()
        .unwrap_or(0);
    eh.input_type = if policy.lld {
        bald_elf_types::SHT_PROGBITS
    } else {
        sections
            .first()
            .map_or(bald_elf_types::SHT_PROGBITS, |s| files[s.file().index()].sections[s.section().index()].sh_type)
    };
    eh.unsorted = unsorted;
    eh.input = bald_eh_frame_policy::input(usize::from(input.cfi), policy.lld);
    if input.opaque {
        eh.table = bald_eh_frame_policy::Table::Omit;
    } else if track {
        bald_eh_frame_plan::plan(diagnostics, &mut eh, *header.unwrap())?;
    } else if policy.header {
        eh.count_estimated = true;
        eh.table = bald_eh_frame_policy::Table::Unique;
    }
    if input.relative {
        bald_eh_frame_convert::prepare(files, &mut eh)?;
    }
    // The plan could not prove every FDE address distinct.
    let unproven = policy.header
        && eh.table == bald_eh_frame_policy::Table::All
        && eh.header_proof.as_ref().is_some_and(|proof| proof.exact);
    if policy.lld && (input.empty_target || unproven) && eh.table != bald_eh_frame_policy::Table::Omit {
        // An empty function starts where the next one does, and LLD writes
        // one `.eh_frame_hdr` row per address. Reserve a row for every FDE:
        // the writer drops the repeats and records the real count, so a
        // settled layout fits whatever the addresses alias, without a walk
        // of every FDE to count them first.
        eh.count_estimated = true;
        eh.table = bald_eh_frame_policy::Table::Unique;
    }
    Ok(eh)
}

/// Whether the FDE at `record` covers no code (`pc_range` zero): an empty
/// function, or GCC's zero-length `.cold` part, starts where the next does.
fn empty_range(data: &[u8], record: usize, pc_enc: u8, elf32: bool) -> bool {
    range_extent(data, record, pc_enc, elf32, false) == Some(0)
}
/// Decode once for GNU zero pruning and its existing header range proof.
#[inline]
fn range_extent(data: &[u8], record: usize, pc_enc: u8, elf32: bool, big: bool) -> Option<u64> {
    let size = match pc_enc & 0x0f {
        0 | 8 if elf32 => 4,
        0 | 8 => 8,
        0x02 | 0x0a => 2,
        0x03 | 0x0b => 4,
        0x04 | 0x0c => 8,
        _ => return None,
    };
    let at = record + 8 + size;
    match size {
        2 => bald_binary_read::read_u16_le(data, at).map(|v| u64::from(if big { v.swap_bytes() } else { v })),
        4 => bald_binary_read::read_u32_le(data, at).map(|v| u64::from(if big { v.swap_bytes() } else { v })),
        _ => bald_binary_read::read_u64_le(data, at).map(|v| if big { v.swap_bytes() } else { v }),
    }
}

/// The fragment list built in parallel: per-section counts, a serial plan
/// over CIEs only, then each section's fragments into its own slice.
fn collect_parallel<'link>(
    sections: &[InputSectionId],
    parsed: Vec<(Vec<Rec>, Vec<CieKey<'link>>)>,
) -> Result<EhFrames> {
    struct Counts {
        fdes: usize,
        fde_bytes: u64,
        /// FDEs preceding each CIE, in record order.
        before_cies: Vec<usize>,
    }
    let counts: Vec<Counts> = parsed
        .par_iter()
        .map(|(recs, _)| {
            let mut counts = Counts { fdes: 0, fde_bytes: 0, before_cies: Vec::new() };
            for rec in recs {
                if rec.is_cie() {
                    counts.before_cies.push(counts.fdes);
                } else {
                    counts.fdes += 1;
                    counts.fde_bytes += u64::from(rec.len);
                }
            }
            counts
        })
        .collect();
    struct SectionPlan {
        first: usize,
        out_off: u64,
        len: usize,
        /// Each CIE's canonical fragment and whether this section emits it.
        cies: Vec<(EhFrameFragmentId, bool)>,
    }
    fn cie_key<'a, 'link>(keys: &'a [CieKey<'link>], rec: &Rec) -> Result<&'a CieKey<'link>> {
        keys.get(rec.payload as usize).ok_or_else(|| missing("CIE record has no deduplication key"))
    }
    let chunk = parsed.len().div_ceil(rayon::current_num_threads() * 4).max(256);
    let chunk_firsts = parsed
        .par_chunks(chunk)
        .enumerate()
        .map(|(index, part)| -> Result<FxHashMap<&CieKey<'link>, (usize, usize)>> {
            let mut firsts = FxHashMap::default();
            for (offset, (recs, keys)) in part.iter().enumerate() {
                let section = index * chunk + offset;
                for (ordinal, rec) in recs.iter().filter(|rec| rec.is_cie()).enumerate() {
                    firsts.entry(cie_key(keys, rec)?).or_insert((section, ordinal));
                }
            }
            Ok(firsts)
        })
        .collect::<Result<Vec<_>>>()?;
    let mut firsts: FxHashMap<&CieKey<'link>, (usize, usize)> = FxHashMap::default();
    for chunk_firsts in chunk_firsts {
        for (key, first) in chunk_firsts {
            firsts.entry(key).or_insert(first);
        }
    }
    let emitted: Vec<(Vec<usize>, u64)> = parsed
        .par_iter()
        .enumerate()
        .map(|(section, (recs, keys))| -> Result<(Vec<usize>, u64)> {
            let (mut ordinals, mut bytes) = (Vec::new(), 0u64);
            for (ordinal, rec) in recs.iter().filter(|rec| rec.is_cie()).enumerate() {
                if firsts[cie_key(keys, rec)?] == (section, ordinal) {
                    ordinals.push(ordinal);
                    bytes += u64::from(rec.len);
                }
            }
            Ok((ordinals, bytes))
        })
        .collect::<Result<_>>()?;
    let mut starts = Vec::with_capacity(parsed.len());
    let (mut frag_count, mut size, mut fde_count) = (0usize, 0u64, 0usize);
    for (counts, (ordinals, bytes)) in counts.iter().zip(&emitted) {
        starts.push((frag_count, size));
        frag_count += counts.fdes + ordinals.len();
        size += counts.fde_bytes + bytes;
        fde_count += counts.fdes;
    }
    let fragment = |section: usize, ordinal: usize| -> Result<EhFrameFragmentId> {
        let (ordinals, _) = &emitted[section];
        let rank = ordinals.partition_point(|&emitted| emitted < ordinal);
        EhFrameFragmentId::try_from_usize(starts[section].0 + counts[section].before_cies[ordinal] + rank)
            .ok_or_else(|| missing("too many rebuilt .eh_frame records"))
    };
    let owners: FxHashMap<&CieKey<'link>, EhFrameFragmentId> = firsts
        .iter()
        .map(|(&key, &(section, ordinal))| Ok((key, fragment(section, ordinal)?)))
        .collect::<Result<_>>()?;
    let plans: Vec<SectionPlan> = parsed
        .par_iter()
        .enumerate()
        .map(|(section, (recs, keys))| -> Result<SectionPlan> {
            let (ordinals, _) = &emitted[section];
            let cies = recs
                .iter()
                .filter(|rec| rec.is_cie())
                .enumerate()
                .map(|(ordinal, rec)| {
                    let emits = ordinals.binary_search(&ordinal).is_ok();
                    let idx = if emits { fragment(section, ordinal)? } else { owners[cie_key(keys, rec)?] };
                    Ok((idx, emits))
                })
                .collect::<Result<Vec<_>>>()?;
            Ok(SectionPlan {
                first: starts[section].0,
                out_off: starts[section].1,
                len: counts[section].fdes + ordinals.len(),
                cies,
            })
        })
        .collect::<Result<_>>()?;
    let mut frags: Vec<Frag> = Vec::with_capacity(frag_count);
    let mut rest = &mut frags.spare_capacity_mut()[..frag_count];
    let mut slots = Vec::with_capacity(plans.len());
    for plan in &plans {
        debug_assert_eq!(plan.first, frag_count - rest.len());
        let (head, tail) = rest.split_at_mut(plan.len);
        slots.push(head);
        rest = tail;
    }
    let written = slots
        .into_par_iter()
        .zip(sections)
        .zip(&parsed)
        .zip(&plans)
        .map(|(((slot, &section), (recs, keys)), plan)| -> Result<()> {
            let (mut at, mut out_off, mut seen_cies) = (0usize, plan.out_off, 0usize);
            for rec in recs {
                let kind = if rec.is_cie() {
                    let (_, emits) = plan.cies[seen_cies];
                    seen_cies += 1;
                    if !emits {
                        continue;
                    }
                    cie_fragment(&keys[rec.payload as usize], rec)?
                } else {
                    // Only CIEs that precede an FDE can own it.
                    let cie = plan.cies[..seen_cies]
                        .get(rec.payload as usize)
                        .map(|&(idx, _)| idx)
                        .ok_or_else(|| missing_message(format!("FDE at {}: CIE not found", rec.in_off)))?;
                    FragKind::Fde { cie, pc_enc: rec.pc_enc }
                };
                slot[at].write(Frag { section, in_off: rec.in_off, len: rec.len, out_off, kind });
                at += 1;
                out_off += u64::from(rec.len);
            }
            if at != slot.len() {
                return Err(literal("rebuilt .eh_frame record count changed"));
            }
            Ok(())
        })
        .collect::<Vec<_>>();
    for result in written {
        result?;
    }
    // SAFETY: every section wrote exactly its planned slice (checked above),
    // and the slices partition the first `frag_count` elements.
    unsafe { frags.set_len(frag_count) };
    let mut eh = EhFrames { frags: std::sync::Arc::new(frags), size, fde_count, ..EhFrames::default() };
    if !eh.frags.is_empty() {
        eh.size += 4; // null terminator record
    }
    Ok(eh)
}
/// The fragment list in one pass over every section's records, for links
/// too small to repay the parallel count/plan/emit passes. Produces the same
/// fragments: CIEs deduplicated in record order, each FDE owned by the CIE
/// ordinal recorded while parsing.
fn collect_serial<'link>(sections: &[InputSectionId], parsed: Vec<(Vec<Rec>, Vec<CieKey<'link>>)>) -> Result<EhFrames> {
    let mut cie_dedup: FxHashMap<CieKey<'link>, EhFrameFragmentId> = FxHashMap::default();
    let mut eh = EhFrames::default();
    let mut frags = Vec::new();
    // Canonical fragments in this section's parsed CIE ordinal order.
    let mut local_cies: Vec<EhFrameFragmentId> = Vec::new();
    for (&section, (recs, keys)) in sections.iter().zip(parsed) {
        let mut keys: Vec<Option<CieKey<'link>>> = keys.into_iter().map(Some).collect();
        local_cies.clear();
        for rec in recs {
            let kind = if rec.is_cie() {
                let key = keys
                    .get_mut(rec.payload as usize)
                    .and_then(Option::take)
                    .ok_or_else(|| missing("CIE record has no deduplication key"))?;
                match cie_dedup.entry(key) {
                    Entry::Occupied(e) => {
                        local_cies.push(*e.get());
                        continue;
                    }
                    Entry::Vacant(e) => {
                        let idx = EhFrameFragmentId::try_from_usize(frags.len())
                            .ok_or_else(|| missing("too many rebuilt .eh_frame records"))?;
                        let kind = cie_fragment(e.key(), &rec)?;
                        e.insert(idx);
                        local_cies.push(idx);
                        kind
                    }
                }
            } else {
                let cie = local_cies
                    .get(rec.payload as usize)
                    .copied()
                    .ok_or_else(|| missing_message(format!("FDE at {}: CIE not found", rec.in_off)))?;
                eh.fde_count += 1;
                FragKind::Fde { cie, pc_enc: rec.pc_enc }
            };
            frags.push(Frag { section, in_off: rec.in_off, len: rec.len, out_off: eh.size, kind });
            eh.size += u64::from(rec.len);
        }
    }
    eh.frags = std::sync::Arc::new(frags);
    if !eh.frags.is_empty() {
        eh.size += 4; // null terminator record
    }
    Ok(eh)
}
/// Parse one .eh_frame section into records, in input order. Pure: touches
/// only this section, so sections can be parsed in parallel.
fn parse_section<'link, const HEADER: bool>(
    files: &[FileRef<'link>],
    resolution: &Resolution<'link>,
    placements: &[&'link mut [Placement]],
    section: InputSectionId,
    obj: &ObjectFile<'link>,
    policy: bald_eh_frame_policy::Policy,
) -> Result<Parsed<'link>> {
    let relas = obj.relas_for(section.section().index())?;
    let mut found = Found::default();
    let parse = |relas, found: &mut Found| {
        parse_records::<HEADER>(files, resolution, placements, section, relas, policy, found)
    };
    if let Some((recs, keys, proof)) = parse(relas, &mut found)? {
        return Ok((recs, keys, found, proof));
    }
    let sorted = sorted_relas(obj, section.section().index())?;
    found = Found { unsorted: true, ..Found::default() };
    let (recs, keys, proof) = parse(&Relocations::Full(&sorted), &mut found)?
        .ok_or_else(|| missing("sorted relocations read as unsorted"))?;
    Ok((recs, keys, found, proof))
}
type ParsedRecords<'link> = (Vec<Rec>, Vec<CieKey<'link>>, Option<Box<bald_eh_frame_plan::Tracker>>);
type Parsed<'link> = (Vec<Rec>, Vec<CieKey<'link>>, Found, Option<Box<bald_eh_frame_plan::Tracker>>);

const _: () = assert!(std::mem::size_of::<ParsedRecords<'static>>() <= 56);
const _: () = assert!(std::mem::size_of::<Parsed<'static>>() <= 64);
/// `parse_section` over relocations in offset order, which the record walk
/// relies on: `None` if they turn out not to be.
fn parse_records<'link, const HEADER: bool>(
    files: &[FileRef<'link>],
    resolution: &Resolution<'link>,
    placements: &[&'link mut [Placement]],
    section: InputSectionId,
    relas: &Relocations<'_>,
    policy: bald_eh_frame_policy::Policy,
    found: &mut Found,
) -> Result<Option<ParsedRecords<'link>>> {
    let obj = files[section.file().index()];
    let data = obj.section_bytes(section.section().index())?;
    found.cfi |= !policy.lld && data.len() > 8;
    let unsorted = found.unsorted;
    let context = HEADER
        .then(|| bald_eh_frame_plan::Context::new(files, resolution, placements, section, data, policy, unsorted));
    // The end of the records walked so far. In offset order, every
    // relocation below it has been consumed.
    let mut proof = HEADER.then(Box::<bald_eh_frame_plan::Tracker>::default);
    let mut walked_end = 0usize;
    // Records average ~32 bytes; one allocation covers most sections.
    let mut out: Vec<Rec> = Vec::with_capacity(data.len() / 32 + 1);
    let mut keys: Vec<CieKey<'link>> = Vec::new();
    // Validate every CIE once, including those no live FDE references.
    // A record index reuses both the encoding and CIE ordinal already stored
    // in `out`. The (u32, u32) hash entry is no larger than (u32, u8).
    let mut local_cies: FxHashMap<u32, u32> = FxHashMap::default();
    let (mut first_cie, mut last_cie) = (None, None);
    // Both streams are ordered by section offset. Consume the relocation
    // stream once instead of binary-searching the whole table for every CIE
    // and FDE; a large Rust object can have thousands of each.
    let mut next_rela = 0;
    let mut live_target = None;
    let mut dropped_fde = false;
    let file_placements: &[Placement] = &placements[section.file().index()][..];
    for entry in bald_eh_frame_read::records(data, if obj.big_endian { Endian::Big } else { Endian::Little }) {
        let record = match entry? {
            // crtend-style terminator; we emit our own at the end. ld
            // ignores what follows one too.
            bald_eh_frame_read::Entry::Terminator { .. } => break,
            bald_eh_frame_read::Entry::Record(record) => record,
        };
        if record.format() != bald_eh_frame_read::Format::Dwarf32 {
            return Err(bald_error::unsupported("64-bit DWARF .eh_frame records are not supported"));
        }
        let pos = record.offset();
        let end = record.end();
        let total = record.total_len();
        let in_off = u32::try_from(pos).map_err(|e| integer(e, ".eh_frame record offset does not fit u32"))?;
        let record_len = u32::try_from(total).map_err(|e| integer(e, ".eh_frame record length does not fit u32"))?;
        let bytes = record.bytes();
        let cie_ptr = u32::try_from(record.id()).map_err(|e| integer(e, ".eh_frame record id exceeds u32"))?;
        // Checked records are contiguous, and the previous iteration consumed
        // every relocation below its end (which is this record's start).
        let record_rela_start = next_rela;
        // Inside the record, in one compare: out of order, a relocation
        // below the record stops the walk, and the check after it finds
        // the relocation left behind.
        while next_rela < relas.len() && (relas.at(next_rela).r_offset as usize).wrapping_sub(pos) < end - pos {
            next_rela += 1;
        }
        walked_end = end;
        let record_relas = &relas.slice(record_rela_start..next_rela);
        // An FDE's pc_begin target symbol, and then its section's placement,
        // are scattered reads: fetch them for the records ahead.
        let target = |ahead: usize| obj.symbols.get(relas.get(next_rela + ahead)?.sym() as usize);
        if let Some(sym) = target(16) {
            prefetch_read(sym);
        }
        if let Some(sym) = target(8)
            && let Some(placement) = file_placements.get(usize::from(sym.st_shndx))
        {
            prefetch_read(placement);
        }
        if cie_ptr == 0 {
            let absptr = if obj.elf32 { 4 } else { 8 };
            let scan = if policy.lld { AugmentationScan::UntilFirstR } else { AugmentationScan::All };
            let raw = fde_encoding(bytes, absptr, scan).map_err(cie_error)?;
            let native = matches!(raw & 15, 0 | 8)
                || if obj.elf32 { matches!(raw & 15, 3 | 11) } else { matches!(raw & 15, 4 | 12) };
            let relative = policy.pic && !policy.lld && raw & 0x70 == 0 && native;
            found.relative |= relative;
            let pc_enc = if !relative {
                raw
            } else if raw & 0x7f == 0 {
                (raw & 0x80) | if obj.elf32 { 0x1b } else { 0x1c }
            } else {
                raw | 0x10
            };
            // CIE: dedup by content + resolved relocation targets.
            let mut relocs = Vec::new();
            for r in record_relas {
                let target = resolve_target(section.file(), obj, resolution, r.sym())?;
                let record_offset = r
                    .r_offset
                    .checked_sub(u64::try_from(pos).map_err(|e| integer(e, ".eh_frame offset exceeds u64"))?)
                    .and_then(|offset| u32::try_from(offset).ok())
                    .ok_or_else(|| missing(".eh_frame relocation offset exceeds u32"))?;
                let location = (u64::from(record_offset) << 32) | u64::from(r.rtype());
                relocs.push((location, target, r.r_addend));
            }
            let key_index = u32::try_from(keys.len()).map_err(|e| integer(e, "too many CIE records"))?;
            let key = CieKey { bytes, relocs, opaque: None };
            keys.push(key);
            let record_index = u32::try_from(out.len()).map_err(|e| integer(e, "too many .eh_frame records"))?;
            out.push(Rec {
                in_off,
                len: record_len,
                payload: key_index,
                pc_enc,
                kind: if relative { RecKind::RelativeCie } else { RecKind::Cie },
            });
            local_cies.insert(in_off, record_index);
            let info = (in_off, key_index, pc_enc, relative);
            first_cie.get_or_insert(info);
            last_cie = Some(info);
        } else {
            // FDE: find its CIE (cie_ptr counts back from the field at pos+4).
            let cie_off = u64::try_from(pos)
                .map_err(|e| integer(e, "FDE offset exceeds u64"))?
                .checked_add(4)
                .ok_or_else(|| missing("FDE CIE-pointer field offset overflows u64"))?
                .checked_sub(cie_ptr as u64)
                .ok_or_else(|| missing_message(format!("FDE at {pos}: bad CIE pointer")))?;
            let cie_off_u32 = u32::try_from(cie_off).map_err(|e| integer(e, ".eh_frame CIE offset exceeds u32"))?;
            let cached = first_cie.filter(|c| c.0 == cie_off_u32).or_else(|| last_cie.filter(|c| c.0 == cie_off_u32));
            let (cie_index, pc_enc, converted) = if let Some((_, index, encoding, relative)) = cached {
                (index, encoding, relative)
            } else {
                let &record = local_cies
                    .get(&cie_off_u32)
                    .ok_or_else(|| missing_message(format!("FDE at {pos}: CIE not found at offset {cie_off}")))?;
                let cie = &out[record as usize];
                (cie.payload, cie.pc_enc, cie.kind == RecKind::RelativeCie)
            };
            // A zero in a relocated range is only its input placeholder.
            // Keep label-difference fields (RISC-V ADD/SUB, for example).
            let extent = if policy.lld { None } else { range_extent(data, pos, pc_enc, obj.elf32, obj.big_endian) };
            if extent == Some(0) {
                let width = match pc_enc & 15 {
                    0 | 8 => {
                        if obj.elf32 {
                            4
                        } else {
                            8
                        }
                    }
                    2 | 10 => 2,
                    3 | 11 => 4,
                    _ => 8,
                };
                let range = pos + 8 + width;
                if !record_relas
                    .iter()
                    .any(|r| r.rtype() != 0 && r.r_offset >= range as u64 && r.r_offset < (range + width) as u64)
                {
                    dropped_fde = true;
                    continue;
                }
            }
            // Drop FDEs whose function landed in a discarded section.
            let pc_start = pos.checked_add(8).ok_or_else(|| missing("FDE pc_begin offset overflows usize"))?;
            let pc_rela = record_relas.iter().find(|rela| rela.r_offset as usize == pc_start);
            if let Some(r) = pc_rela {
                if r.rtype() == 0 && obj.symbols.get(r.sym() as usize).is_some_and(|s| s.is_undef()) {
                    dropped_fde = true;
                    continue;
                }
                let keep = if let Some((symbol, keep)) = live_target
                    && symbol == r.sym()
                {
                    keep
                } else {
                    let keep = (|| {
                        // Partial links neutralize discarded copies with symbol zero,
                        // including real PC-relative relocation types on RISC-V/LoongArch.
                        let symbol = r.sym() as usize;
                        if symbol < obj.first_global {
                            if let Some(target) = obj.sym_real_section(symbol) {
                                if file_placements.get(target.index()).is_some_and(|p| p.out_sec == DROPPED) {
                                    return false;
                                }
                            } else if policy.lld || symbol == 0 {
                                return false;
                            }
                        } else {
                            if symbol == 0 || policy.lld && obj.symbols.get(symbol).is_some_and(|s| s.is_abs()) {
                                return false;
                            }
                            if let Some((target, _)) =
                                bald_eh_frame_policy::section_target(files, resolution, section.file(), r.sym())
                            {
                                if placements[target.file().index()][target.section().index()].out_sec == DROPPED {
                                    return false;
                                }
                            } else if policy.lld {
                                return false;
                            }
                        }
                        true
                    })();
                    live_target = Some((r.sym(), keep));
                    keep
                };
                if !keep {
                    dropped_fde = true;
                    continue;
                }
                // Cheap, from this record and the usual local section symbol:
                // flags the link for `aliased_fdes`.
                let symbol = r.sym() as usize;
                // With a header, LLD already reserves its estimated table.
                if policy.lld
                    && !policy.header
                    && !found.empty_target
                    && (empty_range(data, pos, pc_enc, obj.elf32)
                        || symbol < obj.first_global
                            && obj
                                .sym_real_section(symbol)
                                .is_some_and(|target| obj.sections[target.index()].sh_size == 0))
                {
                    found.empty_target = true;
                }
            } else if policy.lld {
                continue;
            }
            if let Some(proof) = &mut proof {
                proof.observe(
                    context.as_ref().unwrap(),
                    pc_start as u64,
                    pc_enc,
                    converted,
                    pc_rela,
                    *record_relas,
                    extent,
                );
            }
            out.push(Rec { in_off, len: record_len, payload: cie_index, pc_enc, kind: RecKind::Fde });
        }
    }
    // Anything left must lie past the records (after a terminator), in
    // order; else the table was out of order.
    let rest = &relas.slice(next_rela..);
    if rest.first().is_some_and(|r| (r.r_offset as usize) < walked_end) || !rest.is_sorted_by_key(|r| r.r_offset) {
        return Ok(None);
    }
    found.cfi |= !out.is_empty();
    if dropped_fde && out.iter().all(Rec::is_cie) {
        out.clear();
        keys.clear();
    } else if dropped_fde && !policy.lld && keys.len() > 1 {
        retain_live_cies(&mut out, &mut keys);
    }
    Ok(Some((out, keys, proof)))
}
/// Compact both CIE ordinals and key storage after GNU drops dead FDE owners.
fn retain_live_cies(records: &mut Vec<Rec>, keys: &mut Vec<CieKey<'_>>) {
    let mut ordinals = vec![u32::MAX; keys.len()];
    for record in records.iter().filter(|record| !record.is_cie()) {
        ordinals[record.payload as usize] = 0;
    }
    let mut next = 0;
    for ordinal in &mut ordinals {
        if *ordinal == 0 {
            *ordinal = next;
            next += 1;
        }
    }
    records.retain(|record| ordinals[record.payload as usize] != u32::MAX);
    for record in records {
        record.payload = ordinals[record.payload as usize];
    }
    let mut index = 0;
    keys.retain(|_| {
        let keep = ordinals[index] != u32::MAX;
        index += 1;
        keep
    });
}
/// An input `.eh_frame`'s relocations in offset order, which the record
/// walks rely on. Assemblers write them that way; a table that is not (a
/// tool rewrote it; `EhFrames::unsorted`) is sorted into a copy, as lld
/// does, keeping the order of relocations at one offset.
pub fn sorted_relas(obj: &ObjectFile<'_>, shndx: usize) -> Result<Vec<bald_elf_abi::Rela>> {
    let mut sorted = obj.relas_for(shndx)?.to_vec();
    sorted.sort_by_key(|r| r.r_offset);
    Ok(sorted)
}
/// The relocations inside one record, out of its section's `sorted_relas`.
pub fn relas_for_frag<'r>(relas: &Relocations<'r>, frag: &Frag) -> Relocations<'r> {
    let start = frag.in_off as usize;
    let end = start + frag.len as usize;
    let lo = relas.partition_point(|r| (r.r_offset as usize) < start);
    let hi = relas.partition_point(|r| (r.r_offset as usize) < end);
    relas.slice(lo..hi)
}
fn resolve_target<'link>(
    file: FileId,
    obj: &ObjectFile<'link>,
    resolution: &Resolution<'link>,
    sym_idx: u32,
) -> Result<GotTarget> {
    let i = sym_idx as usize;
    if i >= obj.symbols.len() {
        return Err(message(format!("relocation references bad symbol index {i}")));
    }
    if i >= obj.first_global {
        Ok(GotTarget::global(resolution.file_globals[file.index()][i - obj.first_global]))
    } else {
        Ok(GotTarget::local(file, SymbolId::from_u32(sym_idx)))
    }
}
/// Decode an FDE's pc_begin field (already relocated) at absolute address
/// `field_addr`, in a section of the given byte order, returning the
/// function address and whether the pc_range after it, in the same format,
/// is zero. An absolute pointer is `absptr` bytes: the target's word.
pub fn decode_pc_begin_in(bytes: &[u8], enc: u8, field_addr: u64, absptr: usize, big: bool) -> Result<(u64, bool)> {
    if enc == DW_EH_PE_OMIT {
        return Err(bald_error::message(
            bald_error_core::ErrorKind::MalformedInput,
            "eh_frame: FDE with omitted pc_begin",
        )
        .into());
    }
    let truncated = "eh_frame: truncated pc_begin";
    let missing = |m: &str| bald_error::message(bald_error_core::ErrorKind::MalformedInput, m).into_anyhow();
    let u32_at = |bytes: &[u8]| {
        bald_binary_read::read_u32_le(bytes, 0)
            .ok_or_else(|| missing(truncated))
            .map(|v| if big { v.swap_bytes() } else { v })
    };
    // A range too short to read covers something: the record is malformed,
    // and the search table keeps it as it always did.
    let empty4 = |bytes: &[u8]| bald_binary_read::read_u32_le(bytes, 4).is_some_and(|v| v == 0);
    let empty2 = |bytes: &[u8]| bald_binary_read::read_u16_le(bytes, 2).is_some_and(|v| v == 0);
    let u16_at = |bytes: &[u8]| {
        let v = bald_binary_read::read_u16_le(bytes, 0).ok_or_else(|| missing(truncated))?;
        anyhow::Ok(if big { v.swap_bytes() } else { v })
    };
    let (raw, empty): (i64, bool) = match enc & 0x0f {
        DW_EH_PE_SIGNED if absptr == 4 => (u32_at(bytes)? as i32 as i64, empty4(bytes)),
        DW_EH_PE_ABSPTR if absptr == 4 => (u32_at(bytes)? as i64, empty4(bytes)),
        DW_EH_PE_ABSPTR | DW_EH_PE_SIGNED | DW_EH_PE_UDATA8 | DW_EH_PE_SDATA8 => {
            let v = bald_binary_read::read_i64_le(bytes, 0).ok_or_else(|| missing(truncated))?;
            let empty = bald_binary_read::read_i64_le(bytes, 8).is_some_and(|v| v == 0);
            (if big { v.swap_bytes() } else { v }, empty)
        }
        DW_EH_PE_UDATA4 => (u32_at(bytes)? as i64, empty4(bytes)),
        DW_EH_PE_SDATA4 => (u32_at(bytes)? as i32 as i64, empty4(bytes)),
        DW_EH_PE_UDATA2 => (u16_at(bytes)? as i64, empty2(bytes)),
        DW_EH_PE_SDATA2 => (u16_at(bytes)? as i16 as i64, empty2(bytes)),
        f => {
            return Err(bald_error::unsupported(format!("eh_frame: unsupported pc_begin encoding 0x{f:02x}")));
        }
    };
    let pc = match enc & 0x70 {
        0 => raw as u64,
        DW_EH_PE_PCREL => (field_addr as i64).wrapping_add(raw) as u64,
        m => {
            return Err(bald_error::unsupported(format!("eh_frame: unsupported pc_begin modifier 0x{m:02x}")));
        }
    };
    // A 32-bit target's addresses wrap at 2^32: an unsigned 4-byte offset
    // back from the field (`absptr` or `udata4`, PC-relative) must not
    // land above 4 GiB.
    Ok((if absptr == 4 { pc & 0xffff_ffff } else { pc }, empty))
}
/// Keep an unsupported CIE's category at the next typed boundary.
#[cold]
fn cie_error(error: bald_eh_frame_read::augmentation::CieError) -> anyhow::Error {
    if error.kind().is_unsupported() { bald_error::unsupported(error.to_string()) } else { anyhow::Error::new(error) }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn truncated_pc_begin_is_an_error() {
        let error = decode_pc_begin_in(&[0; 3], DW_EH_PE_UDATA4, 0, 8, false).unwrap_err();
        assert!(error.to_string().contains("truncated pc_begin"));
    }
    #[test]
    fn unsupported_cies_keep_their_category() {
        let category = |body: &[u8]| {
            let error = fde_encoding(&[&[0; 8][..], body].concat(), 8, AugmentationScan::All).unwrap_err();
            bald_error::categorize(bald_error_core::ErrorKind::MalformedInput, cie_error(error)).kind()
        };
        assert_eq!(category(&[2, 0]), bald_error_core::ErrorKind::UnsupportedFeature);
        assert_eq!(category(&[1, b'z']), bald_error_core::ErrorKind::MalformedInput);
    }
    #[test]
    fn cie_augmentation_cannot_consume_instructions() {
        let mut cie = vec![0; 8];
        cie.extend_from_slice(&[1, b'z', b'R', 0, 1, 0x7f, 16, 0, DW_EH_PE_PCREL]);
        let error = fde_encoding(&cie, 8, AugmentationScan::All).unwrap_err();
        assert!(error.to_string().contains("truncated"), "{error}");
    }
}
#[cfg(test)]
mod fragment_tests {
    use super::*;
    fn cie(in_off: u32, len: u32, key: u32) -> Rec {
        Rec { in_off, len, payload: key, pc_enc: 0, kind: RecKind::Cie }
    }
    fn fde(in_off: u32, len: u32, cie_index: u32, pc_enc: u8) -> Rec {
        Rec { in_off, len, payload: cie_index, pc_enc, kind: RecKind::Fde }
    }
    fn key(bytes: &'static [u8]) -> CieKey<'static> {
        CieKey { bytes, opaque: None, relocs: Vec::new() }
    }
    fn parsed() -> Vec<(Vec<Rec>, Vec<CieKey<'static>>)> {
        vec![
            (vec![cie(0, 20, 0), fde(20, 24, 0, 0x1b), fde(44, 32, 0, 0x1b)], vec![key(b"cie-a")]),
            // A duplicate CIE, then a new one owning the last FDE.
            (
                vec![cie(0, 20, 0), fde(20, 24, 0, 0x1b), cie(44, 28, 1), fde(72, 16, 1, 0x03)],
                vec![key(b"cie-a"), key(b"cie-b")],
            ),
        ]
    }
    #[test]
    fn many_sections_deduplicate_across_chunks() {
        const KEYS: [&[u8]; 5] = [b"cie-a", b"cie-b", b"cie-c", b"cie-d", b"cie-e"];
        let build = || -> Vec<(Vec<Rec>, Vec<CieKey<'static>>)> {
            (0..2000usize)
                .map(|section| {
                    let (mut recs, mut keys, mut at) = (Vec::new(), Vec::new(), 0u32);
                    for cie_index in 0..1 + section % 3 {
                        recs.push(cie(at, 20, keys.len() as u32));
                        // Later sections introduce later keys.
                        keys.push(key(KEYS[(section / 400 + cie_index) % KEYS.len()]));
                        at += 20;
                        for _ in 0..section % 4 {
                            recs.push(fde(at, 24, cie_index as u32, 0x1b));
                            at += 24;
                        }
                    }
                    (recs, keys)
                })
                .collect()
        };
        let sections: Vec<_> = (0..2000).map(|file| InputSectionId::from_usize_unchecked(file, 1)).collect();
        let serial = collect_serial(&sections, build()).unwrap();
        let parallel = collect_parallel(&sections, build()).unwrap();
        let flat = |eh: &EhFrames| -> Vec<(usize, u32, u64, Option<usize>)> {
            eh.frags
                .iter()
                .map(|frag| {
                    let cie = match frag.kind {
                        FragKind::Cie { .. } => None,
                        FragKind::Fde { cie, .. } => Some(cie.index()),
                    };
                    (frag.section.file().index(), frag.in_off, frag.out_off, cie)
                })
                .collect()
        };
        assert_eq!(flat(&serial), flat(&parallel));
        assert_eq!((serial.size, serial.fde_count), (parallel.size, parallel.fde_count));
    }
    #[test]
    fn removed_cies_keep_dense_live_ownership_in_both_collectors() {
        let build = || {
            let mut records = vec![cie(0, 20, 0), cie(40, 20, 1), fde(60, 24, 1, 0x1b)];
            let mut keys = vec![key(b"dead"), key(b"live")];
            retain_live_cies(&mut records, &mut keys);
            vec![(records, keys)]
        };
        let sections = [InputSectionId::from_usize_unchecked(0, 1)];
        for output in [collect_serial(&sections, build()).unwrap(), collect_parallel(&sections, build()).unwrap()] {
            assert_eq!(output.frags.len(), 2);
            assert_eq!(output.frags[0].in_off, 40);
            assert_eq!(output.frags[1].in_off, 60);
            assert!(matches!(output.frags[1].kind, FragKind::Fde { cie, .. } if cie.index() == 0));
            assert_eq!(output.fde_count, 1);
        }
    }
    #[test]
    fn serial_and_parallel_fragment_lists_agree() {
        let sections = [InputSectionId::from_usize_unchecked(0, 3), InputSectionId::from_usize_unchecked(1, 5)];
        let serial = collect_serial(&sections, parsed()).unwrap();
        let parallel = collect_parallel(&sections, parsed()).unwrap();
        // File, input offset, length, output offset and owning CIE/encoding.
        type Flat = (usize, u32, u32, u64, Option<(usize, u8)>);
        let flat = |eh: &EhFrames| -> Vec<Flat> {
            eh.frags
                .iter()
                .map(|frag| {
                    let fde = match frag.kind {
                        FragKind::Cie { .. } => None,
                        FragKind::Fde { cie, pc_enc } => Some((cie.index(), pc_enc)),
                    };
                    (frag.section.file().index(), frag.in_off, frag.len, frag.out_off, fde)
                })
                .collect()
        };
        assert_eq!(flat(&serial), flat(&parallel));
        assert_eq!((serial.size, serial.fde_count), (parallel.size, parallel.fde_count));
        // Six fragments: the second section's first CIE deduplicates away.
        assert_eq!(serial.frags.len(), 6);
        assert_eq!(serial.fde_count, 4);
    }
}
