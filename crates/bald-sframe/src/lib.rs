//! The merged `.sframe` section (SFrame versions 2 and 3), as GNU ld builds it.
//!
//! Each object has an index of function descriptors (FDEs) and frame rows
//! (FREs). A reader sees one table per section. The merged table sorts live
//! functions by address and retains their rows; `PT_GNU_SFRAME` names it.
//! V2 has 20-byte descriptors. V3 has a 16-byte index with 64-bit field-relative
//! starts and stores the descriptor attributes at the beginning of each row block.

use anyhow::{Context, Result, bail};
use bald_elf_types::{Arch, R_AARCH64_PREL32, R_AARCH64_PREL64, R_X86_64_PC32, R_X86_64_PC64};
use bald_input_types::{FileRef, InputSectionId, SymbolId, SymbolValue};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::{DROPPED, Placement};
use rayon::prelude::*;

const MAGIC: u16 = 0xdee2;
const VERSION_2: u8 = 2;
const VERSION_3: u8 = 3;
const F_FUNC_START_PCREL: u8 = 4;
const MIXED_VERSIONS: &str = "cannot combine SFrame v2 and v3 tables";
const V3_INDEX: usize = 16;
// In v3 the row count, info, info2, and repetition size precede each row block.
const V3_ATTR: usize = 5;
const F_FDE_SORTED: u8 = 1;
const F_FRAME_POINTER: u8 = 2;
const HEADER: usize = 28;
const FDE: usize = 20;
/// An FDE whose FREs repeat every `rep` bytes of its function.
const FDE_PCMASK: u8 = 0x10;
/// An FRE info byte: CFA from the stack pointer, at one 1-byte offset.
const CFA_SP: u8 = 0x03;

/// The merged table's contents, but for addresses.
#[derive(Clone, Debug)]
pub struct Plan {
    version: u8,
    fdes: Vec<Fde>,
    /// FDEs for code the linker made: the PLT.
    synthetic: Vec<Synthetic>,
    /// The ABI and the fixed CFA and RA offsets, which every input shares.
    abi: [u8; 3],
    /// Every input says its functions keep a frame pointer.
    frame_pointer: bool,
    fre_bytes: u64,
    big_endian: bool,
}

/// One kept FDE of an input table.
#[derive(Clone, Copy, Debug)]
struct Fde {
    section: InputSectionId,
    /// The FDE's offset in its input section.
    at: usize,
    /// Its FREs' offset and length in the input section, and their count.
    fres: usize,
    fre_len: usize,
    num_fres: u32,
    /// The symbol and addend of the relocation giving its function's start.
    sym: u32,
    addend: i64,
}

/// An FDE for linker-made code, `size` bytes at `offset` in `section`.
#[derive(Clone, Copy, Debug)]
struct Synthetic {
    section: OutputSectionId,
    offset: u64,
    size: u32,
    /// The FDE's info byte and repetition size.
    info: u8,
    rep: u8,
    /// Its FREs: start offset, info byte and CFA offset each.
    fres: &'static [u8],
}

impl Plan {
    pub fn size(&self) -> u64 {
        let stride = if self.version == VERSION_3 { V3_INDEX } else { FDE };
        (HEADER + (self.fdes.len() + self.synthetic.len()) * stride) as u64 + self.row_bytes()
    }

    fn row_bytes(&self) -> u64 {
        let attributes = if self.version == VERSION_3 { self.synthetic.len() * V3_ATTR } else { 0 };
        self.fre_bytes + attributes as u64
    }

    /// Describe the lazy half of a split IBT PLT. Its resolver pushes the
    /// relocation index after ENDBR, while PLT0 pushes the link map.
    pub fn add_x86_64_ibt_lazy(&mut self, section: OutputSectionId, size: u64) {
        const HEADER: &[u8] = &[0, CFA_SP, 16, 6, CFA_SP, 24];
        const ENTRY: &[u8] = &[0, CFA_SP, 8, 9, CFA_SP, 16];
        let Ok(entries) = u32::try_from(size.saturating_sub(16)) else { return };
        for (offset, size, info, rep, fres) in [(0, 16, 0, 0, HEADER), (16, entries, FDE_PCMASK, 16, ENTRY)] {
            if size != 0 {
                self.fre_bytes += fres.len() as u64;
                self.synthetic.push(Synthetic { section, offset, size, info, rep, fres });
            }
        }
    }

    /// Describe an x86-64 `.plt` of `size` bytes, its header `header` bytes
    /// and its entries `entry` bytes, as GNU ld does: one FDE for the
    /// header, entered with the lazy entry's push done, and one whose FREs
    /// repeat for every entry. An IBT PLT's entries push nothing; its header
    /// pushes twice.
    pub fn add_x86_64_plt(&mut self, section: OutputSectionId, size: u64, header: u64, entry: u64, ibt: bool) {
        const PLT0: &[u8] = &[0, CFA_SP, 16, 6, CFA_SP, 24];
        const IBT_PLT0: &[u8] = &[0, CFA_SP, 8, 6, CFA_SP, 16, 12, CFA_SP, 24];
        const PLTN: &[u8] = &[0, CFA_SP, 8, 11, CFA_SP, 16];
        const IBT_PLTN: &[u8] = &[0, CFA_SP, 8];
        let (Ok(header_size), Ok(entries), Ok(rep)) =
            (u32::try_from(header), u32::try_from(size.saturating_sub(header)), u8::try_from(entry))
        else {
            return;
        };
        let (plt0, pltn) = if ibt { (IBT_PLT0, IBT_PLTN) } else { (PLT0, PLTN) };
        for (offset, size, info, rep, fres) in [(0, header_size, 0, 0, plt0), (header, entries, FDE_PCMASK, rep, pltn)]
        {
            if size == 0 {
                continue;
            }
            self.fre_bytes += fres.len() as u64;
            self.synthetic.push(Synthetic { section, offset, size, info, rep, fres });
        }
    }
}

/// The v2 function-start relocation on `arch`; `None` where
/// SFrame is not defined.
#[expect(clippy::wildcard_enum_match_arm)]
pub fn start_relocation(arch: Arch) -> Option<u32> {
    match arch {
        Arch::X86_64 => Some(R_X86_64_PC32),
        Arch::Aarch64 | Arch::Aarch64Be => Some(R_AARCH64_PREL32),
        Arch::S390x => Some(5), // R_390_PC32
        _ => None,
    }
}

/// Bounds-checked fields of one input table.
struct Reader<'a> {
    bytes: &'a [u8],
    big_endian: bool,
}

impl Reader<'_> {
    // Keep the bounds check at the field use, including in both table specializations.
    #[inline(always)]
    fn field<const N: usize>(&self, at: usize) -> std::result::Result<[u8; N], String> {
        let bytes = self.bytes.get(at..at + N).ok_or("truncated table")?;
        let mut field: [u8; N] = bytes.try_into().unwrap();
        if self.big_endian {
            field.reverse();
        }
        Ok(field)
    }

    #[inline]
    fn u8(&self, at: usize) -> std::result::Result<u8, String> {
        Ok(self.field::<1>(at)?[0])
    }

    #[inline]
    fn u16(&self, at: usize) -> std::result::Result<u16, String> {
        Ok(u16::from_le_bytes(self.field(at)?))
    }

    #[inline]
    fn u32(&self, at: usize) -> std::result::Result<usize, String> {
        Ok(u32::from_le_bytes(self.field(at)?) as usize)
    }
}

/// One input table: its header facts and the FDEs of live functions.
struct Input {
    version: u8,
    abi: [u8; 3],
    frame_pointer: bool,
    big_endian: bool,
    fdes: Vec<Fde>,
}

/// Plan the merged table of `inputs` (the `.sframe` input sections, in
/// input order), keeping the FDEs whose function's section `placements`
/// keeps. `Ok(Err(reason))` means the inputs cannot be merged.
pub fn plan(
    files: &[FileRef],
    placements: &[&mut [Placement]],
    inputs: &[InputSectionId],
    relocation: u32,
) -> Result<std::result::Result<Plan, String>> {
    let parsed = inputs
        .par_iter()
        .map(|&section| -> Result<std::result::Result<Input, String>> {
            let file = &files[section.file().index()];
            let input = parse(file, section, placements[section.file().index()], relocation)?;
            Ok(input.map_err(|reason| format!("{}: {reason}", file.name)))
        })
        .collect::<Result<Vec<_>>>()?;
    let mut merged: Option<Plan> = None;
    for input in parsed {
        let input = match input {
            Ok(input) => input,
            Err(reason) => return Ok(Err(reason)),
        };
        let plan = merged.get_or_insert_with(|| Plan {
            version: input.version,
            fdes: Vec::new(),
            synthetic: Vec::new(),
            abi: input.abi,
            frame_pointer: true,
            fre_bytes: 0,
            big_endian: input.big_endian,
        });
        if input.version != plan.version {
            return Ok(Err(MIXED_VERSIONS.into()));
        }
        if (input.abi, input.big_endian) != (plan.abi, plan.big_endian) {
            return Ok(Err("inputs disagree on the SFrame ABI".into()));
        }
        plan.frame_pointer &= input.frame_pointer;
        plan.fre_bytes += input.fdes.iter().map(|fde| fde.fre_len as u64).sum::<u64>();
        plan.fdes.extend(input.fdes);
    }
    Ok(merged.ok_or_else(|| "no input tables".to_string()))
}

fn parse(
    file: &FileRef,
    section: InputSectionId,
    placements: &[Placement],
    relocation: u32,
) -> Result<std::result::Result<Input, String>> {
    let shndx = section.section().index();
    let bytes = file.section_bytes(shndx)?;
    // Descriptors visit their relocation sites in increasing section-offset order.
    let mut scratch = Vec::new();
    let mut relas = file.relas_for(shndx)?.in_offset_order(&mut scratch).iter();
    let r = Reader { bytes, big_endian: file.big_endian };
    let version = bytes.get(2).copied().unwrap_or(0);
    let v3 = version == VERSION_3;
    Ok((|| {
        let relocation = if v3 {
            match relocation {
                R_X86_64_PC32 => R_X86_64_PC64,
                R_AARCH64_PREL32 => R_AARCH64_PREL64,
                5 => 23, // R_390_PC32 to R_390_PC64
                _ => return Err(format!("no v3 equivalent for start relocation type {relocation}")),
            }
        } else {
            relocation
        };
        let mut input: Option<Input> = None;
        // One table per object; a `-r` output concatenates several, each
        // aligned to 8 bytes.
        let mut start = 0;
        while start < bytes.len() {
            let keep = |at, fde: Fde| {
                let rela = relas
                    .find(|rela| rela.r_offset >= at as u64)
                    .filter(|rela| rela.r_offset == at as u64)
                    .ok_or("an FDE without a start relocation")?;
                if rela.rtype() == 0 {
                    return Ok(None);
                }
                if rela.rtype() != relocation {
                    return Err(format!("FDE start relocation type {}", rela.rtype()));
                }
                let sym = SymbolId::from_u32(rela.sym()).index();
                let live = file
                    .sym_real_section(sym)
                    .and_then(|target| placements.get(target.index()))
                    .is_some_and(|placement| placement.out_sec != DROPPED);
                Ok(live.then_some(Fde { section, sym: rela.sym(), addend: rela.r_addend, ..fde }))
            };
            let (header, end) = if v3 { table::<V3_INDEX>(&r, start, keep) } else { table::<FDE>(&r, start, keep) }?;
            let input = input.get_or_insert_with(|| Input {
                version,
                abi: header.abi,
                frame_pointer: true,
                big_endian: file.big_endian,
                fdes: Vec::new(),
            });
            if input.abi != header.abi {
                return Err("tables disagree on the SFrame ABI".into());
            }
            input.frame_pointer &= header.frame_pointer;
            input.fdes.extend(header.fdes);
            let Some(next) = next_table(bytes, end)? else { break };
            start = next;
        }
        input.ok_or_else(|| "an empty table".to_string())
    })())
}

// Partial links can leave more than one alignment unit of trailing zeroes.
fn next_table(bytes: &[u8], end: usize) -> std::result::Result<Option<usize>, &'static str> {
    let Some(padding) = bytes[end..].iter().position(|&b| b != 0) else { return Ok(None) };
    let start = end + padding;
    if !start.is_multiple_of(8) {
        return Err("bytes between tables");
    }
    Ok(Some(start))
}

/// The header facts and kept FDEs of one table.
struct Table {
    abi: [u8; 3],
    frame_pointer: bool,
    fdes: Vec<Fde>,
}

/// Parse the table at `start`, passing each FDE (its offset, and the FDE
/// with its FREs found) to `keep`, which completes or drops it. Returns the
/// table and its end.
fn table<const STRIDE: usize>(
    r: &Reader,
    start: usize,
    mut keep: impl FnMut(usize, Fde) -> std::result::Result<Option<Fde>, String>,
) -> std::result::Result<(Table, usize), String> {
    if r.u16(start)? != MAGIC {
        return Err("not an SFrame table".to_string());
    }
    let version = r.u8(start + 2)?;
    let expected = if STRIDE == V3_INDEX { VERSION_3 } else { VERSION_2 };
    if version != expected {
        if start != 0 && matches!(version, VERSION_2 | VERSION_3) {
            return Err(MIXED_VERSIONS.into());
        }
        return Err(format!("SFrame version {version}"));
    }
    if STRIDE == V3_INDEX && r.u8(start + 3)? & F_FUNC_START_PCREL == 0 {
        return Err("SFrame v3 function starts must be PC-relative".into());
    }
    let body = start + HEADER + usize::from(r.u8(start + 7)?);
    let (fdes_at, fres_at) = (body + r.u32(start + 20)?, body + r.u32(start + 24)?);
    let fres_end = fres_at + r.u32(start + 16)?;
    if fres_end > r.bytes.len() {
        return Err("FREs past the section".into());
    }
    let count = r.u32(start + 8)?;
    let fdes_end =
        count.checked_mul(STRIDE).and_then(|size| fdes_at.checked_add(size)).ok_or("FDE table is too large")?;
    if fdes_end > fres_at {
        return Err("FDEs overlap or extend past the frame-row table".into());
    }
    let rows = Reader { bytes: &r.bytes[..fres_end], big_endian: r.big_endian };
    let mut fdes = Vec::new();
    for i in 0..count {
        let at = fdes_at + i * STRIDE;
        // The whole entry is copied on output, its padding bytes included.
        r.bytes.get(at..at + STRIDE).ok_or("truncated table")?;
        let (fres, num_fres, info, mut end) = if STRIDE == V3_INDEX {
            let block = fres_at + r.u32(at + 12)?;
            rows.field::<V3_ATTR>(block)?;
            (block, u32::from(rows.u16(block)?), rows.u8(block + 2)?, block + V3_ATTR)
        } else {
            let fres = fres_at + r.u32(at + 8)?;
            (fres, r.u32(at + 12)? as u32, r.u8(at + 16)?, fres)
        };
        let address_size = match info & 0xf {
            0 => 1,
            1 => 2,
            2 => 4,
            kind => return Err(format!("FRE type {kind}")),
        };
        // Each FRE: start address, info byte, then its offsets, whose count
        // and width the info byte gives.
        for _ in 0..num_fres {
            let info = rows.u8(end + address_size)?;
            let width = match (info >> 5) & 3 {
                3 => return Err("FRE offset width 3".into()),
                width => 1 << width,
            };
            end += address_size + 1 + usize::from((info >> 1) & 0xf) * width;
        }
        if end > fres_end {
            return Err("FREs past the table".into());
        }
        let fde = Fde {
            section: InputSectionId::from_usize_unchecked(0, 0),
            at,
            fres,
            fre_len: end - fres,
            num_fres,
            sym: 0,
            addend: 0,
        };
        if let Some(kept) = keep(at, fde)? {
            fdes.push(kept);
        }
    }
    let table = Table {
        abi: [r.u8(start + 4)?, r.u8(start + 5)?, r.u8(start + 6)?],
        frame_pointer: r.u8(start + 3)? & F_FRAME_POINTER != 0,
        fdes,
    };
    Ok((table, fres_end))
}

/// Write `plan`'s table into `out` at `section`, each FDE's function start
/// resolved through `values` (final symbol values by file and symbol), and
/// the linker-made code's through `outsecs`.
pub fn write(
    out: &mut [u8],
    plan: &Plan,
    section: &OutputSection,
    outsecs: &[OutputSection],
    files: &[FileRef],
    values: &[&[SymbolValue]],
    symbol_flags: &[&[u8]],
) -> Result<()> {
    let mut starts = plan
        .fdes
        .iter()
        .enumerate()
        .map(|(index, fde)| {
            let value = values[fde.section.file().index()]
                .get(fde.sym as usize)
                .and_then(|value| value.get(symbol_flags[fde.section.file().index()][fde.sym as usize]))
                .context("an SFrame FDE's function has no address")?;
            Ok((value.wrapping_add_signed(fde.addend), index))
        })
        .collect::<Result<Vec<_>>>()?;
    starts.extend(plan.synthetic.iter().enumerate().map(|(index, fde)| {
        let start = outsecs[fde.section].addr + fde.offset;
        (start, plan.fdes.len() + index)
    }));
    starts.par_sort_unstable();
    if plan.version == VERSION_3 {
        write_sorted::<V3_INDEX>(out, plan, section, files, &starts)
    } else {
        write_sorted::<FDE>(out, plan, section, files, &starts)
    }
}

fn write_sorted<const STRIDE: usize>(
    out: &mut [u8],
    plan: &Plan,
    section: &OutputSection,
    files: &[FileRef],
    starts: &[(u64, usize)],
) -> Result<()> {
    if plan.row_bytes() > u64::from(u32::MAX) {
        bail!(".sframe FREs exceed 4 GiB");
    }
    let be = plan.big_endian;
    let u32_bytes = |v: u32| if be { v.to_be_bytes() } else { v.to_le_bytes() };
    let base = section.offset.get() as usize;
    let table = &mut out[base..base + plan.size() as usize];
    let synthetic_fres = plan.synthetic.iter().map(|fde| fde.fres.len() as u32 / 3);
    let num_fres = plan.fdes.iter().map(|fde| fde.num_fres).sum::<u32>() + synthetic_fres.sum::<u32>();
    let fdes = plan.fdes.len() + plan.synthetic.len();
    let fre_start = HEADER + fdes * STRIDE;
    let counts = [fdes as u32, num_fres, plan.row_bytes() as u32];
    header::<STRIDE>(table, be, plan.abi, plan.frame_pointer, counts);
    if STRIDE == V3_INDEX {
        table[3] |= F_FDE_SORTED;
    }
    let mut fre_at = 0usize;
    for (k, &(start, index)) in starts.iter().enumerate() {
        let at = HEADER + k * STRIDE;
        if STRIDE == V3_INDEX {
            let relative = start.wrapping_sub(section.addr).wrapping_sub(at as u64);
            table[at..at + 8].copy_from_slice(&if be { relative.to_be_bytes() } else { relative.to_le_bytes() });
        } else {
            let relative = i32::try_from(start.wrapping_sub(section.addr) as i64)
                .with_context(|| format!("function at {start:#x} is out of reach of .sframe at {:#x}", section.addr))?;
            table[at..at + 4].copy_from_slice(&u32_bytes(relative as u32));
        }
        let size_at = at + if STRIDE == V3_INDEX { 8 } else { 4 };
        table[size_at + 4..size_at + 8].copy_from_slice(&u32_bytes(fre_at as u32));
        let Some(fde) = plan.fdes.get(index) else {
            let fde = &plan.synthetic[index - plan.fdes.len()];
            let num_fres = fde.fres.len() as u32 / 3;
            table[size_at..size_at + 4].copy_from_slice(&u32_bytes(fde.size));
            if STRIDE == V3_INDEX {
                let attr = fre_start + fre_at;
                let count = num_fres as u16;
                table[attr..attr + 2].copy_from_slice(&if be { count.to_be_bytes() } else { count.to_le_bytes() });
                table[attr + 2..attr + V3_ATTR].copy_from_slice(&[fde.info, 0, fde.rep]);
                fre_at += V3_ATTR;
            } else {
                table[at + 12..at + 16].copy_from_slice(&u32_bytes(num_fres));
                table[at + 16..at + 20].copy_from_slice(&[fde.info, fde.rep, 0, 0]);
            }
            let to = fre_start + fre_at;
            table[to..to + fde.fres.len()].copy_from_slice(fde.fres);
            fre_at += fde.fres.len();
            continue;
        };
        let input = files[fde.section.file().index()].section_bytes(fde.section.section().index())?;
        let input_size = fde.at + (size_at - at);
        table[size_at..size_at + 4].copy_from_slice(&input[input_size..input_size + 4]);
        if STRIDE == FDE {
            table[at + 12..at + FDE].copy_from_slice(&input[fde.at + 12..fde.at + FDE]);
        }
        let to = fre_start + fre_at;
        table[to..to + fde.fre_len].copy_from_slice(&input[fde.fres..fde.fres + fde.fre_len]);
        fre_at += fde.fre_len;
    }
    Ok(())
}

/// Write a table header without an auxiliary header: FDEs at the start of
/// the body, then FREs; `counts` are the FDEs, the FREs and the FRE bytes.
fn header<const STRIDE: usize>(table: &mut [u8], be: bool, abi: [u8; 3], frame_pointer: bool, counts: [u32; 3]) {
    let u32_bytes = |v: u32| if be { v.to_be_bytes() } else { v.to_le_bytes() };
    let magic = if be { MAGIC.to_be_bytes() } else { MAGIC.to_le_bytes() };
    table[..2].copy_from_slice(&magic);
    let (version, flags) = if STRIDE == V3_INDEX {
        (VERSION_3, F_FUNC_START_PCREL)
    } else {
        (VERSION_2, F_FDE_SORTED | if frame_pointer { F_FRAME_POINTER } else { 0 })
    };
    table[2] = version;
    table[3] = flags;
    table[4..7].copy_from_slice(&abi);
    table[7] = 0; // no auxiliary header
    let [fdes, num_fres, fre_bytes] = counts;
    for (at, value) in [(8, fdes), (12, num_fres), (16, fre_bytes), (20, 0), (24, fdes * STRIDE as u32)] {
        table[at..at + 4].copy_from_slice(&u32_bytes(value));
    }
}

/// GNU ld's `-r`: the tables of `bytes`, a relocatable output's `.sframe`
/// (its inputs' tables concatenated), merged into one in place, its FDEs in
/// input order and the rest of the section zeros, as GNU ld writes it; a
/// reader parses one table per section. `relocations` are the section's
/// relocation offsets, each in an FDE's start field, and move with their
/// FDE. `false`, with nothing changed, when the section is not tables
/// (a script put something else in it) or a relocation is elsewhere.
pub fn merge_relocatable(bytes: &mut [u8], big_endian: bool, relocations: &mut [u64]) -> bool {
    merge_relocatable_checked(bytes, big_endian, relocations).unwrap_or(false)
}

/// A mixed-version partial link cannot be consumed as one SFrame table.
pub fn merge_relocatable_checked(bytes: &mut [u8], big_endian: bool, relocations: &mut [u64]) -> Result<bool> {
    if bytes.get(2) == Some(&VERSION_3) {
        merge_tables::<V3_INDEX>(bytes, big_endian, relocations)
    } else {
        merge_tables::<FDE>(bytes, big_endian, relocations)
    }
}

fn merge_tables<const STRIDE: usize>(bytes: &mut [u8], big_endian: bool, relocations: &mut [u64]) -> Result<bool> {
    if relocations.len() > 16 && relocations.is_sorted() {
        merge_impl::<STRIDE, true>(bytes, big_endian, relocations)
    } else {
        merge_impl::<STRIDE, false>(bytes, big_endian, relocations)
    }
}

// Keep cursor setup out of the small/unordered implementation's generated code.
#[inline(never)]
fn merge_impl<const STRIDE: usize, const ORDERED: bool>(
    bytes: &mut [u8],
    big_endian: bool,
    relocations: &mut [u64],
) -> Result<bool> {
    let r = Reader { bytes, big_endian };
    let mut merged: Option<Table> = None;
    let mut single_table = true;
    let mut ordered_fdes = true;
    let mut start = 0;
    while start < bytes.len() {
        let (table, end) = match table::<STRIDE>(&r, start, |_, fde| Ok(Some(fde))) {
            Ok(parsed) => parsed,
            Err(reason) if reason == MIXED_VERSIONS => bail!("{reason}"),
            Err(_) => return Ok(false),
        };
        if let Some(merged) = &mut merged {
            single_table = false;
            if table.abi != merged.abi {
                return Ok(false);
            }
            merged.frame_pointer &= table.frame_pointer;
            ordered_fdes &= merged
                .fdes
                .last()
                .zip(table.fdes.first())
                .is_none_or(|(previous, next)| previous.at + STRIDE <= next.at);
            merged.fdes.extend(table.fdes);
        } else {
            // Retain the first table's allocation. Later descriptor buffers
            // are consumed and released as they join the accumulated table.
            merged = Some(table);
        }
        match next_table(bytes, end) {
            Ok(Some(next)) => start = next,
            Ok(None) => break,
            Err(_) => return Ok(false),
        }
    }
    let Some(Table { abi, frame_pointer, fdes }) = merged else {
        return Ok(false);
    };
    // Where each FDE moves, by its old offset (ascending: tables and their
    // FDEs are in section order).
    let moved = |offset: u64| {
        if single_table {
            // One table's descriptors are contiguous, even with an auxiliary
            // header or a nonzero FDE offset. Every interior byte moves by
            // the same delta; relocation order need not be sorted.
            let first = fdes.first()?.at as u64;
            let end = fdes.last()?.at as u64 + STRIDE as u64;
            return (first..end).contains(&offset).then(|| HEADER as u64 + (offset - first));
        }
        let k = fdes.partition_point(|fde| fde.at as u64 <= offset).checked_sub(1)?;
        let within = offset - fdes[k].at as u64;
        (within < STRIDE as u64).then_some((HEADER + k * STRIDE) as u64 + within)
    };
    let new_offsets = if ORDERED && !single_table && ordered_fdes {
        ordered_offsets::<STRIDE>(&fdes, relocations)
    } else {
        relocations.iter().map(|&r| moved(r)).collect::<Option<Vec<_>>>()
    };
    let Some(new_offsets) = new_offsets else {
        return Ok(false);
    };
    let fre_bytes: usize = fdes.iter().map(|fde| fde.fre_len).sum();
    let num_fres = fdes.iter().map(|fde| fde.num_fres).sum::<u32>();
    let fre_start = HEADER + fdes.len() * STRIDE;
    if fre_start + fre_bytes > bytes.len() || u32::try_from(fre_start + fre_bytes).is_err() {
        return Ok(false);
    }
    let mut merged = vec![0; bytes.len()];
    let counts = [fdes.len() as u32, num_fres, fre_bytes as u32];
    header::<STRIDE>(&mut merged, big_endian, abi, frame_pointer, counts);
    let mut fre_at = 0;
    for (k, fde) in fdes.iter().enumerate() {
        let at = HEADER + k * STRIDE;
        merged[at..at + STRIDE].copy_from_slice(&bytes[fde.at..fde.at + STRIDE]);
        let offset = fre_at as u32;
        let offset = if big_endian { offset.to_be_bytes() } else { offset.to_le_bytes() };
        let offset_at = at + if STRIDE == V3_INDEX { 12 } else { 8 };
        merged[offset_at..offset_at + 4].copy_from_slice(&offset);
        let to = fre_start + fre_at;
        merged[to..to + fde.fre_len].copy_from_slice(&bytes[fde.fres..fde.fres + fde.fre_len]);
        fre_at += fde.fre_len;
    }
    bytes.copy_from_slice(&merged);
    relocations.copy_from_slice(&new_offsets);
    Ok(true)
}

// Sequential descriptors (including repeated interior fields) need no bisection.
// Sparse jumps retain the predecessor lookup instead of walking skipped FDEs.
#[inline(never)]
fn ordered_offsets<const STRIDE: usize>(fdes: &[Fde], relocations: &[u64]) -> Option<Vec<u64>> {
    let mut next = 0;
    let contains = |fde: &Fde, offset: u64| offset >= fde.at as u64 && offset - (fde.at as u64) < STRIDE as u64;
    relocations
        .iter()
        .map(|&offset| {
            let k = if fdes.get(next).is_some_and(|fde| contains(fde, offset)) {
                next
            } else if next != 0 && contains(&fdes[next - 1], offset) {
                next - 1
            } else {
                fdes.partition_point(|fde| fde.at as u64 <= offset).checked_sub(1)?
            };
            next = k + 1;
            let within = offset - fdes[k].at as u64;
            (within < STRIDE as u64).then_some((HEADER + k * STRIDE) as u64 + within)
        })
        .collect()
}

#[cfg(test)]
mod merge_tests;

#[cfg(test)]
mod tests {
    use super::{CFA_SP, FDE, HEADER, MAGIC, Reader, VERSION_2, header, merge_relocatable, table};
    use bald_binary_read::endian::{ByteOrder, Le};

    /// A little-endian table of `n` FDEs with one 3-byte FRE each, whose
    /// CFA offsets are `first`, `first + 1`, ...
    fn tiny(n: u32, first: u8) -> Vec<u8> {
        let mut bytes = vec![0u8; HEADER + n as usize * (FDE + 3)];
        header::<FDE>(&mut bytes, false, [3, 0, 0xf8], false, [n, n, 3 * n]);
        for k in 0..n as usize {
            let at = HEADER + k * FDE;
            bytes[at + 4] = 9; // function size
            bytes[at + 8] = 3 * k as u8; // FRE offset
            bytes[at + 12] = 1; // FRE count
            let fre = HEADER + n as usize * FDE + 3 * k;
            bytes[fre + 1..fre + 3].copy_from_slice(&[CFA_SP, first + k as u8]);
        }
        bytes
    }

    #[test]
    fn relocatable_tables_merge_into_one() {
        let (a, b) = (tiny(2, 8), tiny(1, 16));
        let mut bytes = a.clone();
        bytes.resize(a.len().next_multiple_of(8), 0);
        let second = bytes.len() as u64;
        bytes.extend(&b);
        let fde = |table: u64, k: u64| table + (HEADER + k as usize * FDE) as u64;
        let mut relocations = [fde(0, 0), fde(0, 1), fde(second, 0)];
        assert!(merge_relocatable(&mut bytes, false, &mut relocations));
        assert_eq!(relocations, [fde(0, 0), fde(0, 1), fde(0, 2)]);
        let mut expected = tiny(3, 8);
        expected[HEADER + 3 * FDE + 8] = 16;
        expected.resize(bytes.len(), 0);
        assert_eq!(bytes, expected);
        // The merged table, zero-padded, parses as one.
        let r = Reader { bytes: &bytes, big_endian: false };
        let (merged, _) = table::<FDE>(&r, 0, |_, fde| Ok(Some(fde))).unwrap();
        assert_eq!(merged.fdes.len(), 3);
        // A relocation outside every FDE leaves the section alone.
        let mut concatenated = a.clone();
        concatenated.resize(second as usize, 0);
        concatenated.extend(&b);
        let mut stray = [4];
        let copy = concatenated.clone();
        assert!(!merge_relocatable(&mut concatenated, false, &mut stray));
        assert_eq!(concatenated, copy);
    }

    #[test]
    fn a_function_entry_cut_short_is_an_error() {
        let mut bytes = vec![0u8; HEADER + FDE];
        Le::put_at::<u16>(&mut bytes, 0, MAGIC);
        bytes[2] = VERSION_2;
        bytes[8] = 1; // one FDE, no FREs, both at the start of the body
        bytes[24] = FDE as u8; // the empty FRE table follows the descriptor
        let parse = |bytes: &[u8]| {
            let r = Reader { bytes, big_endian: false };
            table::<FDE>(&r, 0, |_, fde| Ok(Some(fde))).map(|(table, _)| table.fdes.len())
        };
        assert_eq!(parse(&bytes), Ok(1));
        // Everything the parse reads is there, but not the entry's padding.
        assert!(parse(&bytes[..HEADER + 17]).is_err());
    }
}
