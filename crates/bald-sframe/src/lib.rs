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
use bald_layout_merge_types::OutputSection;
use bald_layout_placement::{DROPPED, Placement};
use rayon::prelude::*;

const MAGIC: u16 = 0xdee2;
const VERSION_2: u8 = 2;
const F_FDE_SORTED: u8 = 1;
const F_FRAME_POINTER: u8 = 2;
const HEADER: usize = 28;
const FDE: usize = 20;

/// The merged table's contents, but for addresses.
#[derive(Clone, Debug)]
pub struct Plan {
    fdes: Vec<Fde>,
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

impl Plan {
    pub fn size(&self) -> u64 {
        (HEADER + self.fdes.len() * FDE) as u64 + self.fre_bytes
    }
}

/// The relocation an FDE's start address carries on `arch`; `None` where
/// SFrame is not defined.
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
    let mut fdes = Vec::new();
    for i in 0..r.u32(start + 8)? {
        let at = fdes_at + i * FDE;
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
            let info = r.u8(end + address_size)?;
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
/// resolved through `values` (final symbol values by file and symbol).
pub fn write(
    out: &mut [u8],
    plan: &Plan,
    section: &OutputSection,
    files: &[FileRef],
    values: &[&[SymbolValue]],
) -> Result<()> {
    let mut starts = plan
        .fdes
        .iter()
        .enumerate()
        .map(|(index, fde)| {
            let value = values[fde.section.file().index()]
                .get(fde.sym as usize)
                .and_then(|value| value.get())
                .context("an SFrame FDE's function has no address")?;
            Ok((value.wrapping_add_signed(fde.addend), index))
        })
        .collect::<Result<Vec<_>>>()?;
    starts.par_sort_unstable();
    if plan.fre_bytes > u64::from(u32::MAX) {
        bail!(".sframe FREs exceed 4 GiB");
    }
    let be = plan.big_endian;
    let u32_bytes = |v: u32| if be { v.to_be_bytes() } else { v.to_le_bytes() };
    let base = section.offset as usize;
    let table = &mut out[base..base + plan.size() as usize];
    let num_fres: u32 = plan.fdes.iter().map(|fde| fde.num_fres).sum();
    let fre_start = HEADER + plan.fdes.len() * FDE;
    let magic = if be {
        MAGIC.to_be_bytes()
    } else {
        MAGIC.to_le_bytes()
    };
    table[..2].copy_from_slice(&magic);
    table[2] = VERSION_2;
    table[3] = F_FDE_SORTED
        | if plan.frame_pointer {
            F_FRAME_POINTER
        } else {
            0
        };
    table[4..7].copy_from_slice(&plan.abi);
    table[7] = 0; // no auxiliary header
    for (at, value) in [
        (8, plan.fdes.len() as u32),
        (12, num_fres),
        (16, plan.fre_bytes as u32),
        (20, 0),
        (24, (plan.fdes.len() * FDE) as u32),
    ] {
        table[at..at + 4].copy_from_slice(&u32_bytes(value));
    }
    let mut fre_at = 0usize;
    for (k, &(start, index)) in starts.iter().enumerate() {
        let fde = &plan.fdes[index];
        let input =
            files[fde.section.file().index()].section_bytes(fde.section.section().index())?;
        let relative = i32::try_from(start as i64 - section.addr as i64)
            .ok()
            .with_context(|| {
                format!(
                    "function at {start:#x} is out of reach of .sframe at {:#x}",
                    section.addr
                )
            })?;
        let at = HEADER + k * FDE;
        table[at..at + 4].copy_from_slice(&u32_bytes(relative as u32));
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
