//! .eh_frame rebuilding.
//!
//! Input .eh_frame sections are parsed into CIE and FDE records rather than
//! concatenated blindly, because:
//!   1. FDEs describing COMDAT-discarded functions must be dropped, or the
//!      unwind table contains entries pointing at garbage addresses;
//!   2. identical CIEs (one or two per TU) collapse to one — with hundreds of
//!      input files this is a real size win;
//!   3. .eh_frame_hdr (the binary-search table unwinders actually use, found
//!      via PT_GNU_EH_FRAME) requires knowing every FDE's pc_begin anyway.
//!
//! Both mold and wild parse and rebuild .eh_frame for the same reasons.
use bald_eh_frame_types::{EhFrameFragmentId, EhFrames, Frag, FragKind};

use anyhow::{Context, Result, bail};
use bald_got_types::GotTarget;
use bald_reloc_records::Relocations;
use rayon::prelude::*;
use rustc_hash::FxHashMap;
use std::collections::hash_map::Entry;

use bald_args_diagnostics::Diagnostics;
use bald_binary_read::leb128::Leb128Error;
use bald_input_types::{FileRef, InputSectionId, ObjectFile};
use bald_layout_placement::{EH_FRAME_SEC, Placement};

use bald_parallel_write::prefetch_read;
use bald_resolve_types::Resolution;

// DW_EH_PE pointer encodings
const DW_EH_PE_ABSPTR: u8 = 0x00;
const DW_EH_PE_ULEB128: u8 = 0x01;
const DW_EH_PE_UDATA2: u8 = 0x02;
const DW_EH_PE_UDATA4: u8 = 0x03;
const DW_EH_PE_UDATA8: u8 = 0x04;
const DW_EH_PE_SIGNED: u8 = 0x08;
const DW_EH_PE_SLEB128: u8 = 0x09;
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
    // Pack record-relative offset and relocation type together: equal bytes
    // and symbols can still have different rules
    // (for example, R_RISCV_ADD8 versus R_RISCV_SUB8).
    relocs: Vec<(u64, GotTarget, i64)>,
}

struct Reader<'a>(bald_binary_read::Cursor<'a>);

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Reader(bald_binary_read::Cursor::new(data))
    }
    fn u8(&mut self) -> Result<u8> {
        self.0.read_u8().context("eh_frame: truncated")
    }
    fn uleb(&mut self) -> Result<u64> {
        self.0
            .read_uleb128()
            .map_err(|error| leb_error(error, "unsigned", "u64"))
    }
    fn sleb(&mut self) -> Result<i64> {
        self.0
            .read_sleb128()
            .map_err(|error| leb_error(error, "signed", "i64"))
    }
    fn skip(&mut self, n: usize) -> Result<()> {
        self.0.skip(n).context("eh_frame: truncated")
    }
    fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        self.0.take(n).context("eh_frame: truncated")
    }
    fn skip_cstr(&mut self) -> Result<&'a [u8]> {
        let rest = self.0.remaining();
        let len = rest
            .iter()
            .position(|&b| b == 0)
            .context("eh_frame: truncated")?;
        self.skip(len + 1)?;
        Ok(&rest[..len])
    }
    /// `absptr` is the width of DW_EH_PE_absptr: the target's word.
    fn skip_encoded_ptr(&mut self, enc: u8, absptr: usize) -> Result<()> {
        match enc & 0x0f {
            DW_EH_PE_ABSPTR | DW_EH_PE_SIGNED => self.skip(absptr),
            DW_EH_PE_UDATA8 | DW_EH_PE_SDATA8 => self.skip(8),
            DW_EH_PE_UDATA4 | DW_EH_PE_SDATA4 => self.skip(4),
            DW_EH_PE_UDATA2 | DW_EH_PE_SDATA2 => self.skip(2),
            DW_EH_PE_ULEB128 | DW_EH_PE_SLEB128 => self.uleb().map(|_| ()),
            f => Err(bald_error::unsupported(format!(
                "eh_frame: unsupported pointer encoding 0x{f:02x}"
            ))),
        }
    }
}

fn leb_error(error: Leb128Error, kind: &str, max: &str) -> anyhow::Error {
    match error {
        Leb128Error::Truncated => anyhow::anyhow!("eh_frame: truncated"),
        Leb128Error::Overflow => anyhow::anyhow!("eh_frame: {kind} LEB128 exceeds {max}"),
        Leb128Error::TooLong => anyhow::anyhow!("eh_frame: {kind} LEB128 is too long"),
    }
}

/// Parse a CIE's augmentation data and return the FDE pointer encoding.
/// `absptr` is the target's word size, which an absolute pointer occupies.
pub fn parse_cie_fde_enc(cie_bytes: &[u8], absptr: usize) -> Result<u8> {
    // Skip length (4) + CIE id (4).
    let body = cie_bytes
        .get(8..)
        .context("eh_frame: CIE is shorter than its header")?;
    let mut r = Reader::new(body);
    let version = r.u8()?;
    if version != 1 && version != 3 {
        return Err(bald_error::unsupported(format!(
            "eh_frame: unsupported CIE version {version}"
        )));
    }
    let aug = r.skip_cstr()?;
    r.uleb()?; // code alignment factor
    r.sleb()?; // data alignment factor
    if version == 1 {
        r.u8()?; // return address register
    } else {
        r.uleb()?;
    }
    let mut fde_enc = DW_EH_PE_ABSPTR;
    // Without the 'z' length prefix the data follows inline, as LLD reads it.
    let sized = aug.first() == Some(&b'z');
    let mut augmentation = if sized {
        let augmentation_len = usize::try_from(r.uleb()?)
            .context("eh_frame: augmentation data length exceeds usize")?;
        Reader::new(r.bytes(augmentation_len)?)
    } else {
        r
    };
    for &c in &aug[usize::from(sized)..] {
        match c {
            b'L' => {
                augmentation.u8()?; // LSDA encoding
            }
            b'P' => {
                let enc = augmentation.u8()?;
                augmentation.skip_encoded_ptr(enc, absptr)?; // personality pointer
            }
            b'R' => fde_enc = augmentation.u8()?,
            b'S' | b'B' | b'G' => {}
            c => {
                return Err(bald_error::unsupported(format!(
                    "eh_frame: unsupported augmentation character {:?}",
                    c as char
                )));
            }
        }
    }
    Ok(fde_enc)
}

/// One parsed record, in input order. Everything here is derivable from the
/// section alone; anything needing cross-section state (CIE dedup, fragment
/// index, output offset) is left to the fold in `collect`.
///
/// Kept to 16 bytes and free of owned allocations: there is one of these per
/// input record (tens of thousands on a large link) and the fold walks them
/// all. CIE dedup keys, which do own a Vec, live in a separate per-section
/// list — there are only one or two CIEs per section.
struct Rec {
    in_off: u32,
    len: u32,
    /// Index into the sparse CIE-key array: this CIE, or an FDE's owner.
    payload: u32,
    /// FDE pointer encoding, parsed once at its CIE.
    pc_enc: u8,
    is_cie: bool,
}

const _: [(); 16] = [(); std::mem::size_of::<Rec>()];

/// Parse and lay out all input .eh_frame sections.
///
/// Record parsing is per-section and runs in parallel; CIE dedup, fragment
/// order and output offsets are then folded in serially over the sections in
/// input order, so the result is identical to a sequential walk.
pub fn collect<'link>(
    diagnostics: &Diagnostics,
    files: &[FileRef<'link>],
    resolution: &Resolution<'link>,
    placements: &[&'link mut [Placement]],
    (lld, header): (bool, bool),
) -> Result<EhFrames> {
    let policy = bald_eh_frame_policy::Policy {
        files,
        resolution,
        placements,
        lld,
        header,
        header_check: Default::default(),
        omit_header: Default::default(),
    };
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

    let parsed: Vec<Result<Parsed<'link>>> = sections
        .par_iter()
        .map(|&section| {
            let obj = &files[section.file().index()];
            parse_section(&policy, section, obj)
                .with_context(|| format!("{}: bad .eh_frame", obj.name))
        })
        .collect();
    let parsed = parsed.into_iter().collect::<Result<Vec<_>>>()?;
    let unsorted = (sections.iter().zip(&parsed))
        .filter(|(_, (_, _, unsorted))| *unsorted)
        .map(|(&section, _)| section)
        .collect();
    let parsed: Vec<_> = parsed
        .into_iter()
        .map(|(recs, keys, _)| (recs, keys))
        .collect();
    let records: usize = parsed.iter().map(|(recs, _)| recs.len()).sum();
    let mut eh = if !bald_performance_policy::unwind::PRODUCTION.parallel_fragments(records) {
        collect_serial(&sections, parsed)?
    } else {
        collect_parallel(&sections, parsed)?
    };
    if eh.size == 0
        && sections.iter().any(|s| {
            files[s.file().index()]
                .section_bytes(s.section().index())
                .is_ok_and(|b| b.starts_with(&[0; 4]))
        })
    {
        eh.size = 4;
    }
    eh.omit_hdr = policy
        .omit_header
        .load(std::sync::atomic::Ordering::Relaxed);
    if header && eh.omit_hdr {
        diagnostics.warn(format_args!(".eh_frame has an FDE without a section-relative initial location; no .eh_frame_hdr table will be created"));
    }
    eh.header_check = policy
        .header_check
        .load(std::sync::atomic::Ordering::Relaxed)
        || sections.windows(2).any(|s| s[0].file() == s[1].file());
    // BFD allocates a zero-entry header for an input larger than its
    // eight-byte minimum, even when a leading terminator removes all records.
    if eh.frags.is_empty() {
        eh.header_check = !lld
            && sections
                .iter()
                .any(|s| files[s.file().index()].sections[s.section().index()].sh_size > 8);
    }
    eh.unsorted = unsorted;
    Ok(eh)
}

/// The fragment list built in parallel: per-section counts, a serial plan
/// over CIEs only, then each section's fragments into its own slice.
fn collect_parallel<'link>(
    sections: &[InputSectionId],
    parsed: Vec<(Vec<Rec>, Vec<CieKey<'link>>)>,
) -> Result<EhFrames> {
    // Records keep section order. Only CIE deduplication is order-dependent,
    // and each section has few CIEs: count every section's FDEs in parallel,
    // assign fragment indices and offsets with a serial walk over CIEs only,
    // then emit each section's fragments into its own slice in parallel.
    struct Counts {
        fdes: usize,
        fde_bytes: u64,
        /// FDEs preceding each CIE, in record order.
        before_cies: Vec<usize>,
    }
    let counts: Vec<Counts> = parsed
        .par_iter()
        .map(|(recs, _)| {
            let mut counts = Counts {
                fdes: 0,
                fde_bytes: 0,
                before_cies: Vec::new(),
            };
            for rec in recs {
                if rec.is_cie {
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
    // CIEs deduplicate by first occurrence in record order. Chrome has 40k
    // sections but two distinct CIEs, and planning them in one serial walk
    // took 12 ms: chunks find each key's first occurrence in parallel, then
    // sections count what they emit, and only a prefix sum is serial.
    fn cie_key<'a, 'link>(keys: &'a [CieKey<'link>], rec: &Rec) -> Result<&'a CieKey<'link>> {
        keys.get(rec.payload as usize)
            .context("CIE record has no deduplication key")
    }
    let chunk = parsed
        .len()
        .div_ceil(rayon::current_num_threads() * 4)
        .max(256);
    let chunk_firsts = parsed
        .par_chunks(chunk)
        .enumerate()
        .map(
            |(index, part)| -> Result<FxHashMap<&CieKey<'link>, (usize, usize)>> {
                let mut firsts = FxHashMap::default();
                for (offset, (recs, keys)) in part.iter().enumerate() {
                    let section = index * chunk + offset;
                    for (ordinal, rec) in recs.iter().filter(|rec| rec.is_cie).enumerate() {
                        firsts
                            .entry(cie_key(keys, rec)?)
                            .or_insert((section, ordinal));
                    }
                }
                Ok(firsts)
            },
        )
        .collect::<Result<Vec<_>>>()?;
    let mut firsts: FxHashMap<&CieKey<'link>, (usize, usize)> = FxHashMap::default();
    for chunk_firsts in chunk_firsts {
        for (key, first) in chunk_firsts {
            firsts.entry(key).or_insert(first);
        }
    }
    // Each section's emitted CIEs (by ordinal) and their bytes.
    let emitted: Vec<(Vec<usize>, u64)> = parsed
        .par_iter()
        .enumerate()
        .map(|(section, (recs, keys))| -> Result<(Vec<usize>, u64)> {
            let (mut ordinals, mut bytes) = (Vec::new(), 0u64);
            for (ordinal, rec) in recs.iter().filter(|rec| rec.is_cie).enumerate() {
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
    // An emitted CIE's fragment follows the FDEs and emitted CIEs before it.
    let fragment = |section: usize, ordinal: usize| -> Result<EhFrameFragmentId> {
        let (ordinals, _) = &emitted[section];
        let rank = ordinals.partition_point(|&emitted| emitted < ordinal);
        EhFrameFragmentId::try_from_usize(
            starts[section].0 + counts[section].before_cies[ordinal] + rank,
        )
        .context("too many rebuilt .eh_frame records")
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
                .filter(|rec| rec.is_cie)
                .enumerate()
                .map(|(ordinal, rec)| {
                    let emits = ordinals.binary_search(&ordinal).is_ok();
                    let idx = if emits {
                        fragment(section, ordinal)?
                    } else {
                        owners[cie_key(keys, rec)?]
                    };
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
        .map(|(((slot, &section), (recs, _)), plan)| -> Result<()> {
            let (mut at, mut out_off, mut seen_cies) = (0usize, plan.out_off, 0usize);
            for rec in recs {
                let kind = if rec.is_cie {
                    let (_, emits) = plan.cies[seen_cies];
                    seen_cies += 1;
                    if !emits {
                        continue;
                    }
                    FragKind::Cie
                } else {
                    // Only CIEs that precede an FDE can own it.
                    let cie = plan.cies[..seen_cies]
                        .get(rec.payload as usize)
                        .map(|&(idx, _)| idx)
                        .with_context(|| format!("FDE at {}: CIE not found", rec.in_off))?;
                    FragKind::Fde {
                        cie,
                        pc_enc: rec.pc_enc,
                    }
                };
                slot[at].write(Frag {
                    section,
                    in_off: rec.in_off,
                    len: rec.len,
                    out_off,
                    kind,
                });
                at += 1;
                out_off += u64::from(rec.len);
            }
            if at != slot.len() {
                bail!("rebuilt .eh_frame record count changed");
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
    let mut eh = EhFrames {
        frags,
        size,
        fde_count,
        ..EhFrames::default()
    };
    if !eh.frags.is_empty() {
        eh.size += 4; // null terminator record
    }
    Ok(eh)
}

/// The fragment list in one pass over every section's records, for links
/// too small to repay the parallel count/plan/emit passes. Produces the same
/// fragments: CIEs deduplicated in record order, each FDE owned by the CIE
/// ordinal recorded while parsing.
fn collect_serial<'link>(
    sections: &[InputSectionId],
    parsed: Vec<(Vec<Rec>, Vec<CieKey<'link>>)>,
) -> Result<EhFrames> {
    let mut cie_dedup: FxHashMap<CieKey<'link>, EhFrameFragmentId> = FxHashMap::default();
    let mut eh = EhFrames::default();
    // Canonical fragments in this section's parsed CIE ordinal order.
    let mut local_cies: Vec<EhFrameFragmentId> = Vec::new();
    for (&section, (recs, keys)) in sections.iter().zip(parsed) {
        let mut keys: Vec<Option<CieKey<'link>>> = keys.into_iter().map(Some).collect();
        local_cies.clear();
        for rec in recs {
            let kind = if rec.is_cie {
                let key = keys
                    .get_mut(rec.payload as usize)
                    .and_then(Option::take)
                    .context("CIE record has no deduplication key")?;
                match cie_dedup.entry(key) {
                    Entry::Occupied(e) => {
                        local_cies.push(*e.get());
                        continue;
                    }
                    Entry::Vacant(e) => {
                        let idx = EhFrameFragmentId::try_from_usize(eh.frags.len())
                            .context("too many rebuilt .eh_frame records")?;
                        e.insert(idx);
                        local_cies.push(idx);
                        FragKind::Cie
                    }
                }
            } else {
                let cie = local_cies
                    .get(rec.payload as usize)
                    .copied()
                    .with_context(|| format!("FDE at {}: CIE not found", rec.in_off))?;
                eh.fde_count += 1;
                FragKind::Fde {
                    cie,
                    pc_enc: rec.pc_enc,
                }
            };
            eh.frags.push(Frag {
                section,
                in_off: rec.in_off,
                len: rec.len,
                out_off: eh.size,
                kind,
            });
            eh.size += u64::from(rec.len);
        }
    }
    if !eh.frags.is_empty() {
        eh.size += 4; // null terminator record
    }
    Ok(eh)
}

/// Parse one .eh_frame section into records, in input order. Pure: touches
/// only this section, so sections can be parsed in parallel.
/// The third field says the section's relocations were out of offset order
/// (`EhFrames::unsorted`).
fn parse_section<'link>(
    policy: &bald_eh_frame_policy::Policy<'_, 'link>,
    section: InputSectionId,
    obj: &ObjectFile<'link>,
) -> Result<Parsed<'link>> {
    let relas = obj.relas_for(section.section().index())?;
    let parse = |relas| parse_records(policy, section, obj, relas);
    if let Some((recs, keys)) = parse(relas)? {
        return Ok((recs, keys, false));
    }
    let sorted = sorted_relas(obj, section.section().index())?;
    let (recs, keys) =
        parse(&Relocations::Full(&sorted))?.context("sorted relocations read as unsorted")?;
    Ok((recs, keys, true))
}

type Parsed<'link> = (Vec<Rec>, Vec<CieKey<'link>>, bool);

/// `parse_section` over relocations in offset order, which the record walk
/// relies on: `None` if they turn out not to be.
fn parse_records<'link>(
    policy: &bald_eh_frame_policy::Policy<'_, 'link>,
    section: InputSectionId,
    obj: &ObjectFile<'link>,
    relas: &Relocations<'_>,
) -> Result<Option<(Vec<Rec>, Vec<CieKey<'link>>)>> {
    let (resolution, placements) = (policy.resolution, policy.placements);
    let data = obj.section_bytes(section.section().index())?;
    // The end of the records walked so far. In offset order, every
    // relocation below it has been consumed.
    let mut walked_end = 0usize;
    let mut header_probe = bald_eh_frame_policy::header::Probe::default();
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
    let mut dropped_fde = false;
    let file_placements: &[Placement] = &placements[section.file().index()][..];
    for entry in bald_eh_frame_read::records_in(data, obj.big_endian) {
        let record = match entry? {
            // crtend-style terminator; we emit our own at the end. ld
            // ignores what follows one too.
            bald_eh_frame_read::Entry::Terminator { .. } => break,
            bald_eh_frame_read::Entry::Record(record) => record,
        };
        if record.format() != bald_eh_frame_read::Format::Dwarf32 {
            return Err(bald_error::unsupported(
                "64-bit DWARF .eh_frame records are not supported",
            ));
        }
        let pos = record.offset();
        let end = record.end();
        let total = record.total_len();
        let in_off = u32::try_from(pos).context(".eh_frame record offset does not fit u32")?;
        let record_len =
            u32::try_from(total).context(".eh_frame record length does not fit u32")?;
        let bytes = record.bytes();
        let cie_ptr = u32::try_from(record.id()).context(".eh_frame record id exceeds u32")?;
        // Checked records are contiguous, and the previous iteration consumed
        // every relocation below its end (which is this record's start).
        let record_rela_start = next_rela;
        // Inside the record, in one compare: out of order, a relocation
        // below the record stops the walk, and the check after it finds
        // the relocation left behind.
        while next_rela < relas.len()
            && (relas.at(next_rela).r_offset as usize).wrapping_sub(pos) < end - pos
        {
            next_rela += 1;
        }
        walked_end = end;
        let record_relas = &relas.slice(record_rela_start..next_rela);
        // An FDE's pc_begin target symbol, and then its section's placement,
        // are scattered reads: fetch them for the records ahead.
        let target = |ahead: usize| {
            obj.symbols
                .get(relas.get(next_rela + ahead)?.sym() as usize)
        };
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
            let pc_enc = parse_cie_fde_enc(bytes, absptr)?;
            // CIE: dedup by content + resolved relocation targets.
            let mut relocs = Vec::new();
            for r in record_relas {
                let target =
                    bald_eh_frame_policy::resolve_target(section.file(), obj, resolution, r.sym())?;
                let record_offset = r
                    .r_offset
                    .checked_sub(u64::try_from(pos).context(".eh_frame offset exceeds u64")?)
                    .and_then(|offset| u32::try_from(offset).ok())
                    .context(".eh_frame relocation offset exceeds u32")?;
                let location = (u64::from(record_offset) << 32) | u64::from(r.rtype());
                relocs.push((location, target, r.r_addend));
            }
            let key_index = u32::try_from(keys.len()).context("too many CIE records")?;
            let key = CieKey { bytes, relocs };
            keys.push(key);
            let record_index = u32::try_from(out.len()).context("too many .eh_frame records")?;
            out.push(Rec {
                in_off,
                len: record_len,
                payload: key_index,
                pc_enc,
                is_cie: true,
            });
            local_cies.insert(in_off, record_index);
            let info = (in_off, key_index, pc_enc);
            first_cie.get_or_insert(info);
            last_cie = Some(info);
        } else {
            // FDE: find its CIE (cie_ptr counts back from the field at pos+4).
            let cie_off = u64::try_from(pos)
                .context("FDE offset exceeds u64")?
                .checked_add(4)
                .context("FDE CIE-pointer field offset overflows u64")?
                .checked_sub(cie_ptr as u64)
                .with_context(|| format!("FDE at {pos}: bad CIE pointer"))?;
            let cie_off_u32 = u32::try_from(cie_off).context(".eh_frame CIE offset exceeds u32")?;
            let cached = first_cie
                .filter(|c| c.0 == cie_off_u32)
                .or_else(|| last_cie.filter(|c| c.0 == cie_off_u32));
            let (cie_index, pc_enc) = if let Some((_, index, encoding)) = cached {
                (index, encoding)
            } else {
                let &record = local_cies
                    .get(&cie_off_u32)
                    .with_context(|| format!("FDE at {pos}: CIE not found at offset {cie_off}"))?;
                let cie = &out[record as usize];
                (cie.payload, cie.pc_enc)
            };

            // Drop FDEs whose function landed in a discarded section.
            let pc_start = pos
                .checked_add(8)
                .context("FDE pc_begin offset overflows usize")?;
            let pc_rela = record_relas
                .iter()
                .find(|rela| rela.r_offset as usize == pc_start);
            if !policy.keep(section, obj, pc_rela, (&mut header_probe, bytes, pc_enc))? {
                dropped_fde = true;
                continue;
            }
            if policy.header
                && bald_eh_frame_policy::header::width(pc_enc, if obj.elf32 { 4 } else { 8 })
                    .is_some_and(|w| {
                        record_relas
                            .iter()
                            .any(|r| r.r_offset == (pc_start + w) as u64)
                    })
            {
                policy
                    .header_check
                    .store(true, std::sync::atomic::Ordering::Relaxed);
            }

            out.push(Rec {
                in_off,
                len: record_len,
                payload: cie_index,
                pc_enc,
                is_cie: false,
            });
        }
    }
    // Anything left must lie past the records (after a terminator), in
    // order; else the table was out of order.
    let rest = &relas.slice(next_rela..);
    if rest
        .first()
        .is_some_and(|r| (r.r_offset as usize) < walked_end)
        || !rest.is_sorted_by_key(|r| r.r_offset)
    {
        return Ok(None);
    }
    if dropped_fde && out.iter().all(|record| record.is_cie) {
        out.clear();
        keys.clear();
    }
    Ok(Some((out, keys)))
}

#[inline(always)]
pub fn frag_bytes<'link>(files: &[FileRef<'link>], frag: &Frag) -> Result<&'link [u8]> {
    let data = files[frag.section.file().index()].section_bytes(frag.section.section().index())?;
    Ok(&data[frag.in_off as usize..(frag.in_off + frag.len) as usize])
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

/// Decode an FDE's pc_begin field (already relocated) at absolute address
/// `field_addr`, in a section of the given byte order, returning the
/// function address and whether the pc_range after it, in the same format,
/// is zero. An absolute pointer is `absptr` bytes: the target's word.
pub fn decode_pc_begin_in(
    bytes: &[u8],
    enc: u8,
    field_addr: u64,
    absptr: usize,
    big: bool,
) -> Result<(u64, bool)> {
    if enc == DW_EH_PE_OMIT {
        bail!("eh_frame: FDE with omitted pc_begin");
    }
    let truncated = "eh_frame: truncated pc_begin";
    let u32_at = |bytes: &[u8]| {
        bald_binary_read::read_u32_le(bytes, 0)
            .context(truncated)
            .map(|v| if big { v.swap_bytes() } else { v })
    };
    // A range too short to read covers something: the record is malformed,
    // and the search table keeps it as it always did.
    let empty4 = |bytes: &[u8]| bald_binary_read::read_u32_le(bytes, 4).is_some_and(|v| v == 0);
    let empty2 = |bytes: &[u8]| bald_binary_read::read_u16_le(bytes, 2).is_some_and(|v| v == 0);
    let u16_at = |bytes: &[u8]| {
        let v = bald_binary_read::read_u16_le(bytes, 0).context(truncated)?;
        anyhow::Ok(if big { v.swap_bytes() } else { v })
    };
    let (raw, empty): (i64, bool) = match enc & 0x0f {
        DW_EH_PE_SIGNED if absptr == 4 => (u32_at(bytes)? as i32 as i64, empty4(bytes)),
        DW_EH_PE_ABSPTR if absptr == 4 => (u32_at(bytes)? as i64, empty4(bytes)),
        DW_EH_PE_ABSPTR | DW_EH_PE_SIGNED | DW_EH_PE_UDATA8 | DW_EH_PE_SDATA8 => {
            let v = bald_binary_read::read_i64_le(bytes, 0).context(truncated)?;
            let empty = bald_binary_read::read_i64_le(bytes, 8).is_some_and(|v| v == 0);
            (if big { v.swap_bytes() } else { v }, empty)
        }
        DW_EH_PE_UDATA4 => (u32_at(bytes)? as i64, empty4(bytes)),
        DW_EH_PE_SDATA4 => (u32_at(bytes)? as i32 as i64, empty4(bytes)),
        DW_EH_PE_UDATA2 => (u16_at(bytes)? as i64, empty2(bytes)),
        DW_EH_PE_SDATA2 => (u16_at(bytes)? as i16 as i64, empty2(bytes)),
        f => {
            return Err(bald_error::unsupported(format!(
                "eh_frame: unsupported pc_begin encoding 0x{f:02x}"
            )));
        }
    };
    let pc = match enc & 0x70 {
        0 => raw as u64,
        DW_EH_PE_PCREL => (field_addr as i64).wrapping_add(raw) as u64,
        m => {
            return Err(bald_error::unsupported(format!(
                "eh_frame: unsupported pc_begin modifier 0x{m:02x}"
            )));
        }
    };
    // A 32-bit target's addresses wrap at 2^32: an unsigned 4-byte offset
    // back from the field (`absptr` or `udata4`, PC-relative) must not
    // land above 4 GiB.
    Ok((if absptr == 4 { pc & 0xffff_ffff } else { pc }, empty))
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
    fn rejects_leb128_values_wider_than_the_destination() {
        let mut unsigned = [0x80; 10];
        unsigned[9] = 0x02;
        let error = Reader::new(&unsigned).uleb().unwrap_err();
        assert!(error.to_string().contains("exceeds u64"), "{error}");

        let mut signed = [0x80; 10];
        signed[9] = 0x01;
        let error = Reader::new(&signed).sleb().unwrap_err();
        assert!(error.to_string().contains("exceeds i64"), "{error}");
    }

    #[test]
    fn cie_augmentation_cannot_consume_instructions() {
        let mut cie = vec![0; 8];
        cie.extend_from_slice(&[1, b'z', b'R', 0, 1, 0x7f, 16, 0, DW_EH_PE_PCREL]);

        let error = parse_cie_fde_enc(&cie, 8).unwrap_err();
        assert!(error.to_string().contains("truncated"), "{error}");
    }
}

#[cfg(test)]
mod fragment_tests {
    use super::*;

    fn cie(in_off: u32, len: u32, key: u32) -> Rec {
        Rec {
            in_off,
            len,
            payload: key,
            pc_enc: 0,
            is_cie: true,
        }
    }

    fn fde(in_off: u32, len: u32, cie_index: u32, pc_enc: u8) -> Rec {
        Rec {
            in_off,
            len,
            payload: cie_index,
            pc_enc,
            is_cie: false,
        }
    }

    fn key(bytes: &'static [u8]) -> CieKey<'static> {
        CieKey {
            bytes,
            relocs: Vec::new(),
        }
    }

    fn parsed() -> Vec<(Vec<Rec>, Vec<CieKey<'static>>)> {
        vec![
            (
                vec![cie(0, 20, 0), fde(20, 24, 0, 0x1b), fde(44, 32, 0, 0x1b)],
                vec![key(b"cie-a")],
            ),
            // A duplicate CIE, then a new one owning the last FDE.
            (
                vec![
                    cie(0, 20, 0),
                    fde(20, 24, 0, 0x1b),
                    cie(44, 28, 1),
                    fde(72, 16, 1, 0x03),
                ],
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
        let sections: Vec<_> = (0..2000)
            .map(|file| InputSectionId::from_usize_unchecked(file, 1))
            .collect();
        let serial = collect_serial(&sections, build()).unwrap();
        let parallel = collect_parallel(&sections, build()).unwrap();
        let flat = |eh: &EhFrames| -> Vec<(usize, u32, u64, Option<usize>)> {
            eh.frags
                .iter()
                .map(|frag| {
                    let cie = match frag.kind {
                        FragKind::Cie => None,
                        FragKind::Fde { cie, .. } => Some(cie.index()),
                    };
                    (frag.section.file().index(), frag.in_off, frag.out_off, cie)
                })
                .collect()
        };
        assert_eq!(flat(&serial), flat(&parallel));
        assert_eq!(
            (serial.size, serial.fde_count),
            (parallel.size, parallel.fde_count)
        );
    }

    #[test]
    fn serial_and_parallel_fragment_lists_agree() {
        let sections = [
            InputSectionId::from_usize_unchecked(0, 3),
            InputSectionId::from_usize_unchecked(1, 5),
        ];
        let serial = collect_serial(&sections, parsed()).unwrap();
        let parallel = collect_parallel(&sections, parsed()).unwrap();
        // File, input offset, length, output offset and owning CIE/encoding.
        type Flat = (usize, u32, u32, u64, Option<(usize, u8)>);
        let flat = |eh: &EhFrames| -> Vec<Flat> {
            eh.frags
                .iter()
                .map(|frag| {
                    let fde = match frag.kind {
                        FragKind::Cie => None,
                        FragKind::Fde { cie, pc_enc } => Some((cie.index(), pc_enc)),
                    };
                    (
                        frag.section.file().index(),
                        frag.in_off,
                        frag.len,
                        frag.out_off,
                        fde,
                    )
                })
                .collect()
        };
        assert_eq!(flat(&serial), flat(&parallel));
        assert_eq!(
            (serial.size, serial.fde_count),
            (parallel.size, parallel.fde_count)
        );
        // Six fragments: the second section's first CIE deduplicates away.
        assert_eq!(serial.frags.len(), 6);
        assert_eq!(serial.fde_count, 4);
    }
}
