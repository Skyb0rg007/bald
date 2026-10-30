//! The merged `.sframe` section (SFrame version 2), as GNU ld builds it.
//!
//! The assembler (`--gsframe`) gives each object one table: a 28-byte
//! header, 20-byte function descriptor entries (FDEs) whose start addresses
//! are 32-bit PC-relative relocations, and the frame row entries (FREs) the
//! FDEs index. FREs are relative to their function, so they survive
//! relocation unchanged. A reader parses one table per section, so
//! concatenated inputs hide every table after the first. The merged table
//! keeps the FDEs of live functions, stores their start addresses relative
//! to the output section, sorts them by address (`SFRAME_F_FDE_SORTED`) and
//! copies their FREs; `PT_GNU_SFRAME` names it.
//!
//! Binning plans the table once liveness is known; output writes it once
//! addresses are.

use anyhow::{Context, Result, bail};
use bald_elf_types::{Arch, R_AARCH64_PREL32, R_X86_64_PC32};
use bald_input_types::{FileRef, InputSectionId, SymbolId, SymbolValue};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::{DROPPED, Placement};
use rayon::prelude::*;

const MAGIC: u16 = 0xdee2;
const VERSION_2: u8 = 2;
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
        (HEADER + (self.fdes.len() + self.synthetic.len()) * FDE) as u64 + self.fre_bytes
    }

    /// Describe an x86-64 `.plt` of `size` bytes, its header `header` bytes
    /// and its entries `entry` bytes, as GNU ld does: one FDE for the
    /// header, entered with the lazy entry's push done, and one whose FREs
    /// repeat for every entry. An IBT PLT's entries push nothing; its header
    /// pushes twice.
    pub fn add_x86_64_plt(
        &mut self,
        section: OutputSectionId,
        size: u64,
        header: u64,
        entry: u64,
        ibt: bool,
    ) {
        const PLT0: &[u8] = &[0, CFA_SP, 16, 6, CFA_SP, 24];
        const IBT_PLT0: &[u8] = &[0, CFA_SP, 8, 6, CFA_SP, 16, 12, CFA_SP, 24];
        const PLTN: &[u8] = &[0, CFA_SP, 8, 11, CFA_SP, 16];
        const IBT_PLTN: &[u8] = &[0, CFA_SP, 8];
        let (Ok(header_size), Ok(entries), Ok(rep)) = (
            u32::try_from(header),
            u32::try_from(size.saturating_sub(header)),
            u8::try_from(entry),
        ) else {
            return;
        };
        let (plt0, pltn) = if ibt {
            (IBT_PLT0, IBT_PLTN)
        } else {
            (PLT0, PLTN)
        };
        for (offset, size, info, rep, fres) in [
            (0, header_size, 0, 0, plt0),
            (header, entries, FDE_PCMASK, rep, pltn),
        ] {
            if size == 0 {
                continue;
            }
            self.fre_bytes += fres.len() as u64;
            self.synthetic.push(Synthetic {
                section,
                offset,
                size,
                info,
                rep,
                fres,
            });
        }
    }
}

/// The relocation an FDE's start address carries on `arch`; `None` where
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
    fn field<const N: usize>(&self, at: usize) -> std::result::Result<[u8; N], String> {
        let bytes = self.bytes.get(at..at + N).ok_or("truncated table")?;
        let mut field: [u8; N] = bytes.try_into().unwrap();
        if self.big_endian {
            field.reverse();
        }
        Ok(field)
    }

    fn u8(&self, at: usize) -> std::result::Result<u8, String> {
        Ok(self.field::<1>(at)?[0])
    }

    fn u16(&self, at: usize) -> std::result::Result<u16, String> {
        Ok(u16::from_le_bytes(self.field(at)?))
    }

    fn u32(&self, at: usize) -> std::result::Result<usize, String> {
        Ok(u32::from_le_bytes(self.field(at)?) as usize)
    }
}

/// One input table: its header facts and the FDEs of live functions.
struct Input {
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
            let input = parse(
                file,
                section,
                placements[section.file().index()],
                relocation,
            )?;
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
            fdes: Vec::new(),
            synthetic: Vec::new(),
            abi: input.abi,
            frame_pointer: true,
            fre_bytes: 0,
            big_endian: input.big_endian,
        });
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
    let relas = file.relas_for(shndx)?;
    let r = Reader {
        bytes,
        big_endian: file.big_endian,
    };
    Ok((|| {
        let mut input: Option<Input> = None;
        // One table per object; a `-r` output concatenates several, each
        // aligned to 8 bytes.
        let mut start = 0;
        while start < bytes.len() {
            let (header, end) = table(&r, start, |at, fde| {
                let rela = relas
                    .get(relas.partition_point(|rela| (rela.r_offset as usize) < at))
                    .filter(|rela| rela.r_offset as usize == at)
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
                Ok(live.then_some(Fde {
                    section,
                    sym: rela.sym(),
                    addend: rela.r_addend,
                    ..fde
                }))
            })?;
            let input = input.get_or_insert_with(|| Input {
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
            // GNU ld's (and bald's) `-r` table keeps its inputs' size, the
            // rest zeros.
            if bytes[end..].iter().all(|&b| b == 0) {
                break;
            }
            start = end.next_multiple_of(8);
            if bytes
                .get(end..start.min(bytes.len()))
                .is_some_and(|pad| pad.iter().any(|&b| b != 0))
            {
                return Err("bytes between tables".into());
            }
        }
        input.ok_or_else(|| "an empty table".to_string())
    })())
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
fn table(
    r: &Reader,
    start: usize,
    mut keep: impl FnMut(usize, Fde) -> std::result::Result<Option<Fde>, String>,
) -> std::result::Result<(Table, usize), String> {
    if r.u16(start)? != MAGIC {
        return Err("not an SFrame table".to_string());
    }
    let version = r.u8(start + 2)?;
    if version != VERSION_2 {
        return Err(format!("SFrame version {version}"));
    }
    let body = start + HEADER + usize::from(r.u8(start + 7)?);
    let (fdes_at, fres_at) = (body + r.u32(start + 20)?, body + r.u32(start + 24)?);
    let fres_end = fres_at + r.u32(start + 16)?;
    if fres_end > r.bytes.len() {
        return Err("FREs past the section".into());
    }
    let count = r.u32(start + 8)?;
    let fdes_end = count
        .checked_mul(FDE)
        .and_then(|size| fdes_at.checked_add(size))
        .ok_or("FDE table is too large")?;
    if fdes_end > fres_at {
        return Err("FDEs overlap or extend past the frame-row table".into());
    }
    let rows = Reader {
        bytes: &r.bytes[..fres_end],
        big_endian: r.big_endian,
    };
    let mut fdes = Vec::new();
    for i in 0..count {
        let at = fdes_at + i * FDE;
        // The whole entry is copied on output, its padding bytes included.
        r.bytes.get(at..at + FDE).ok_or("truncated table")?;
        let fres = fres_at + r.u32(at + 8)?;
        let num_fres = r.u32(at + 12)? as u32;
        let address_size = match r.u8(at + 16)? & 0xf {
            0 => 1,
            1 => 2,
            2 => 4,
            kind => return Err(format!("FRE type {kind}")),
        };
        // Each FRE: start address, info byte, then its offsets, whose count
        // and width the info byte gives.
        let mut end = fres;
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
        fdes.extend(keep(at, fde)?);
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
                .and_then(|value| {
                    value.get(symbol_flags[fde.section.file().index()][fde.sym as usize])
                })
                .context("an SFrame FDE's function has no address")?;
            Ok((value.wrapping_add_signed(fde.addend), index))
        })
        .collect::<Result<Vec<_>>>()?;
    starts.extend(plan.synthetic.iter().enumerate().map(|(index, fde)| {
        let start = outsecs[fde.section].addr + fde.offset;
        (start, plan.fdes.len() + index)
    }));
    starts.par_sort_unstable();
    if plan.fre_bytes > u64::from(u32::MAX) {
        bail!(".sframe FREs exceed 4 GiB");
    }
    let be = plan.big_endian;
    let u32_bytes = |v: u32| if be { v.to_be_bytes() } else { v.to_le_bytes() };
    let base = section.offset.get() as usize;
    let table = &mut out[base..base + plan.size() as usize];
    let synthetic_fres = plan.synthetic.iter().map(|fde| fde.fres.len() as u32 / 3);
    let num_fres =
        plan.fdes.iter().map(|fde| fde.num_fres).sum::<u32>() + synthetic_fres.sum::<u32>();
    let fdes = plan.fdes.len() + plan.synthetic.len();
    let fre_start = HEADER + fdes * FDE;
    let counts = [fdes as u32, num_fres, plan.fre_bytes as u32];
    header(table, be, plan.abi, plan.frame_pointer, counts);
    let mut fre_at = 0usize;
    for (k, &(start, index)) in starts.iter().enumerate() {
        let relative = i32::try_from(start.wrapping_sub(section.addr) as i64)
            .ok()
            .with_context(|| {
                format!(
                    "function at {start:#x} is out of reach of .sframe at {:#x}",
                    section.addr
                )
            })?;
        let at = HEADER + k * FDE;
        table[at..at + 4].copy_from_slice(&u32_bytes(relative as u32));
        let Some(fde) = plan.fdes.get(index) else {
            let fde = &plan.synthetic[index - plan.fdes.len()];
            let num_fres = fde.fres.len() as u32 / 3;
            table[at + 4..at + 8].copy_from_slice(&u32_bytes(fde.size));
            table[at + 8..at + 12].copy_from_slice(&u32_bytes(fre_at as u32));
            table[at + 12..at + 16].copy_from_slice(&u32_bytes(num_fres));
            table[at + 16..at + 20].copy_from_slice(&[fde.info, fde.rep, 0, 0]);
            let to = fre_start + fre_at;
            table[to..to + fde.fres.len()].copy_from_slice(fde.fres);
            fre_at += fde.fres.len();
            continue;
        };
        let input =
            files[fde.section.file().index()].section_bytes(fde.section.section().index())?;
        // Function size, then (rewritten) FRE offset and count, then the
        // info, repetition-size and padding bytes.
        table[at + 4..at + 8].copy_from_slice(&input[fde.at + 4..fde.at + 8]);
        table[at + 8..at + 12].copy_from_slice(&u32_bytes(fre_at as u32));
        table[at + 12..at + 16].copy_from_slice(&u32_bytes(fde.num_fres));
        table[at + 16..at + 20].copy_from_slice(&input[fde.at + 16..fde.at + 20]);
        let to = fre_start + fre_at;
        table[to..to + fde.fre_len].copy_from_slice(&input[fde.fres..fde.fres + fde.fre_len]);
        fre_at += fde.fre_len;
    }
    Ok(())
}

/// Write a table header without an auxiliary header: FDEs at the start of
/// the body, then FREs; `counts` are the FDEs, the FREs and the FRE bytes.
fn header(table: &mut [u8], be: bool, abi: [u8; 3], frame_pointer: bool, counts: [u32; 3]) {
    let u32_bytes = |v: u32| if be { v.to_be_bytes() } else { v.to_le_bytes() };
    let magic = if be {
        MAGIC.to_be_bytes()
    } else {
        MAGIC.to_le_bytes()
    };
    table[..2].copy_from_slice(&magic);
    table[2] = VERSION_2;
    table[3] = F_FDE_SORTED | if frame_pointer { F_FRAME_POINTER } else { 0 };
    table[4..7].copy_from_slice(&abi);
    table[7] = 0; // no auxiliary header
    let [fdes, num_fres, fre_bytes] = counts;
    for (at, value) in [
        (8, fdes),
        (12, num_fres),
        (16, fre_bytes),
        (20, 0),
        (24, fdes * FDE as u32),
    ] {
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
    if relocations.len() > 16 && relocations.is_sorted() {
        merge_impl::<true>(bytes, big_endian, relocations)
    } else {
        merge_impl::<false>(bytes, big_endian, relocations)
    }
}

// Keep cursor setup out of the small/unordered implementation's generated code.
#[inline(never)]
fn merge_impl<const ORDERED: bool>(
    bytes: &mut [u8],
    big_endian: bool,
    relocations: &mut [u64],
) -> bool {
    let r = Reader { bytes, big_endian };
    let mut merged: Option<Table> = None;
    let mut single_table = true;
    let mut ordered_fdes = true;
    let mut start = 0;
    while start < bytes.len() {
        let Ok((table, end)) = table(&r, start, |_, fde| Ok(Some(fde))) else {
            return false;
        };
        let rest = &bytes[end..];
        if let Some(merged) = &mut merged {
            single_table = false;
            if table.abi != merged.abi {
                return false;
            }
            merged.frame_pointer &= table.frame_pointer;
            ordered_fdes &= merged
                .fdes
                .last()
                .zip(table.fdes.first())
                .is_none_or(|(previous, next)| previous.at + FDE <= next.at);
            merged.fdes.extend(table.fdes);
        } else {
            // Retain the first table's allocation. Later descriptor buffers
            // are consumed and released as they join the accumulated table.
            merged = Some(table);
        }
        if rest.iter().all(|&b| b == 0) {
            break;
        }
        start = end.next_multiple_of(8);
        if rest.iter().take(start - end).any(|&b| b != 0) {
            return false;
        }
    }
    let Some(Table {
        abi,
        frame_pointer,
        fdes,
    }) = merged
    else {
        return false;
    };
    // Where each FDE moves, by its old offset (ascending: tables and their
    // FDEs are in section order).
    let moved = |offset: u64| {
        if single_table {
            // One table's descriptors are contiguous, even with an auxiliary
            // header or a nonzero FDE offset. Every interior byte moves by
            // the same delta; relocation order need not be sorted.
            let first = fdes.first()?.at as u64;
            let end = fdes.last()?.at as u64 + FDE as u64;
            return (first..end)
                .contains(&offset)
                .then(|| HEADER as u64 + (offset - first));
        }
        let k = fdes
            .partition_point(|fde| fde.at as u64 <= offset)
            .checked_sub(1)?;
        let within = offset - fdes[k].at as u64;
        (within < FDE as u64).then_some((HEADER + k * FDE) as u64 + within)
    };
    let new_offsets = if ORDERED && !single_table && ordered_fdes {
        ordered_offsets(&fdes, relocations)
    } else {
        relocations
            .iter()
            .map(|&r| moved(r))
            .collect::<Option<Vec<_>>>()
    };
    let Some(new_offsets) = new_offsets else {
        return false;
    };
    let fre_bytes: usize = fdes.iter().map(|fde| fde.fre_len).sum();
    let num_fres = fdes.iter().map(|fde| fde.num_fres).sum::<u32>();
    let fre_start = HEADER + fdes.len() * FDE;
    if fre_start + fre_bytes > bytes.len() || u32::try_from(fre_start + fre_bytes).is_err() {
        return false;
    }
    let mut merged = vec![0; bytes.len()];
    let counts = [fdes.len() as u32, num_fres, fre_bytes as u32];
    header(&mut merged, big_endian, abi, frame_pointer, counts);
    let mut fre_at = 0;
    for (k, fde) in fdes.iter().enumerate() {
        let at = HEADER + k * FDE;
        merged[at..at + FDE].copy_from_slice(&bytes[fde.at..fde.at + FDE]);
        let offset = fre_at as u32;
        let offset = if big_endian {
            offset.to_be_bytes()
        } else {
            offset.to_le_bytes()
        };
        merged[at + 8..at + 12].copy_from_slice(&offset);
        let to = fre_start + fre_at;
        merged[to..to + fde.fre_len].copy_from_slice(&bytes[fde.fres..fde.fres + fde.fre_len]);
        fre_at += fde.fre_len;
    }
    bytes.copy_from_slice(&merged);
    relocations.copy_from_slice(&new_offsets);
    true
}

// Sequential descriptors (including repeated interior fields) need no bisection.
// Sparse jumps retain the predecessor lookup instead of walking skipped FDEs.
#[inline(never)]
fn ordered_offsets(fdes: &[Fde], relocations: &[u64]) -> Option<Vec<u64>> {
    let mut next = 0;
    let contains =
        |fde: &Fde, offset: u64| offset >= fde.at as u64 && offset - (fde.at as u64) < FDE as u64;
    relocations
        .iter()
        .map(|&offset| {
            let k = if fdes.get(next).is_some_and(|fde| contains(fde, offset)) {
                next
            } else if next != 0 && contains(&fdes[next - 1], offset) {
                next - 1
            } else {
                fdes.partition_point(|fde| fde.at as u64 <= offset)
                    .checked_sub(1)?
            };
            next = k + 1;
            let within = offset - fdes[k].at as u64;
            (within < FDE as u64).then_some((HEADER + k * FDE) as u64 + within)
        })
        .collect()
}

#[cfg(test)]
mod merge_tests;

#[cfg(test)]
mod tests {
    use super::{CFA_SP, FDE, HEADER, MAGIC, Reader, VERSION_2, header, merge_relocatable, table};

    /// A little-endian table of `n` FDEs with one 3-byte FRE each, whose
    /// CFA offsets are `first`, `first + 1`, ...
    fn tiny(n: u32, first: u8) -> Vec<u8> {
        let mut bytes = vec![0u8; HEADER + n as usize * (FDE + 3)];
        header(&mut bytes, false, [3, 0, 0xf8], false, [n, n, 3 * n]);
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
        let r = Reader {
            bytes: &bytes,
            big_endian: false,
        };
        let (merged, _) = table(&r, 0, |_, fde| Ok(Some(fde))).unwrap();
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
        bytes[..2].copy_from_slice(&MAGIC.to_le_bytes());
        bytes[2] = VERSION_2;
        bytes[8] = 1; // one FDE, no FREs, both at the start of the body
        bytes[24] = FDE as u8; // the empty FRE table follows the descriptor
        let parse = |bytes: &[u8]| {
            let r = Reader {
                bytes,
                big_endian: false,
            };
            table(&r, 0, |_, fde| Ok(Some(fde))).map(|(table, _)| table.fdes.len())
        };
        assert_eq!(parse(&bytes), Ok(1));
        // Everything the parse reads is there, but not the entry's padding.
        assert!(parse(&bytes[..HEADER + 17]).is_err());
    }
}
