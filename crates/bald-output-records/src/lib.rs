//! `--oformat ihex` and `--oformat srec`: the loadable image as Intel HEX or
//! Motorola S-records, written as binutils writes them. BFD gets one write
//! per input section and per run of padding between them, and starts a new
//! run of records at each, so the records here break at the same places:
//! for a link ld can make the same way, the files are byte for byte ld's.

use anyhow::{Context, Result, bail};
use bald_elf_types::SHF_ALLOC;
use bald_input_types::FileRef;
use bald_layout_merge_types::OutputSection;
use bald_layout_placement::Placement;
use std::path::Path;

/// One write: a load address and the staged ELF's bytes for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Piece {
    pub lma: u64,
    pub offset: u64,
    pub size: u64,
}

/// The writes BFD would see, in address order: each loaded output section
/// split at its input sections, with the padding between them its own.
pub fn pieces(
    files: &[FileRef<'_>],
    outsecs: &[OutputSection],
    placements: &[&mut [Placement]],
) -> Vec<Piece> {
    let mut spans: Vec<Vec<(u64, u64)>> = vec![Vec::new(); outsecs.len()];
    for (file, file_placements) in files.iter().zip(placements) {
        for (index, placement) in file_placements.iter().enumerate() {
            let Some(output) = placement.out_sec.output_section() else {
                continue;
            };
            let size = file
                .sections
                .get(index)
                .map_or(0, |section| section.sh_size);
            if size > 0 {
                spans[output.index()].push((placement.offset, size));
            }
        }
    }
    let mut pieces = Vec::new();
    for (section, mut spans) in outsecs.iter().zip(spans) {
        if section.flags & SHF_ALLOC == 0 || section.is_nobits() || section.size == 0 {
            continue;
        }
        spans.sort_unstable();
        let mut piece = |start: u64, end: u64| {
            pieces.push(Piece {
                lma: section.lma + start,
                offset: section.offset + start,
                size: end - start,
            })
        };
        let mut cursor = 0;
        for (start, size) in spans {
            let end = (start + size).min(section.size);
            if start > cursor {
                piece(cursor, start);
            }
            if end > cursor.max(start) {
                piece(cursor.max(start), end);
                cursor = end;
            }
        }
        if cursor < section.size {
            piece(cursor, section.size);
        }
    }
    pieces.sort_by_key(|piece| piece.lma);
    pieces
}

const DIGITS: &[u8; 16] = b"0123456789ABCDEF";

fn hex(out: &mut Vec<u8>, byte: u8) {
    out.extend_from_slice(&[
        DIGITS[usize::from(byte >> 4)],
        DIGITS[usize::from(byte & 15)],
    ]);
}

fn ihex_record(out: &mut Vec<u8>, kind: u8, address: u16, data: &[u8]) {
    out.push(b':');
    let [high, low] = address.to_be_bytes();
    let mut sum = data.len() as u8;
    sum = sum.wrapping_add(high).wrapping_add(low).wrapping_add(kind);
    for byte in [data.len() as u8, high, low, kind] {
        hex(out, byte);
    }
    for &byte in data {
        hex(out, byte);
        sum = sum.wrapping_add(byte);
    }
    hex(out, sum.wrapping_neg());
    out.extend_from_slice(b"\r\n");
}

/// Intel HEX, as BFD's `ihex_write_object_contents` writes it: 16-byte
/// records, an extended segment address below 1 MiB and an extended linear
/// address above, records never crossing 64 KiB, and the entry point.
pub fn ihex(elf: &[u8], pieces: &[Piece], entry: u64) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let (mut segment_base, mut linear_base) = (0u64, 0u64);
    for piece in pieces {
        let mut data = bytes(elf, piece)?;
        let mut address = piece.lma;
        while !data.is_empty() {
            if address < segment_base
                || address - segment_base < linear_base
                || address - segment_base - linear_base > 0xffff
            {
                if linear_base == 0 && address <= 0xf_ffff {
                    segment_base = address & 0xf_0000;
                    ihex_record(&mut out, 2, 0, &((segment_base >> 4) as u16).to_be_bytes());
                } else {
                    if segment_base != 0 {
                        ihex_record(&mut out, 2, 0, &[0, 0]);
                        segment_base = 0;
                    }
                    linear_base = address & 0xffff_0000;
                    if address > linear_base + 0xffff || address > u64::from(u32::MAX) {
                        bail!("address {address:#x} out of range for Intel Hex file");
                    }
                    ihex_record(&mut out, 4, 0, &((linear_base >> 16) as u16).to_be_bytes());
                }
            }
            let at = (address - linear_base - segment_base) as usize;
            let now = data.len().min(16).min(0x1_0000 - at);
            ihex_record(&mut out, 0, at as u16, &data[..now]);
            address += now as u64;
            data = &data[now..];
        }
    }
    if entry != 0 {
        if entry <= 0xf_ffff {
            let segment = ((entry & 0xf_0000) >> 12) as u8;
            ihex_record(
                &mut out,
                3,
                0,
                &[segment, 0, (entry >> 8) as u8, entry as u8],
            );
        } else {
            ihex_record(&mut out, 5, 0, &(entry as u32).to_be_bytes());
        }
    }
    ihex_record(&mut out, 1, 0, &[]);
    Ok(out)
}

fn srec_record(out: &mut Vec<u8>, kind: u8, address: u64, data: &[u8]) {
    out.push(b'S');
    out.push(b'0' + kind);
    let address_bytes = match kind {
        3 | 7 => 4,
        2 | 8 => 3,
        _ => 2,
    };
    let count = (address_bytes + data.len() + 1) as u8;
    hex(out, count);
    let mut sum = count;
    for shift in (0..address_bytes).rev() {
        let byte = (address >> (shift * 8)) as u8;
        hex(out, byte);
        sum = sum.wrapping_add(byte);
    }
    for &byte in data {
        hex(out, byte);
        sum = sum.wrapping_add(byte);
    }
    hex(out, !sum);
    out.extend_from_slice(b"\r\n");
}

/// Motorola S-records, as BFD's `srec_write_object_contents` writes them:
/// an S0 header naming the file, 16-byte data records of the narrowest
/// address width every piece fits (S1, S2 or S3), and the matching
/// terminator carrying the entry point.
pub fn srec(elf: &[u8], pieces: &[Piece], entry: u64, name: &str) -> Result<Vec<u8>> {
    let kind = pieces
        .iter()
        .map(|piece| match piece.lma + piece.size - 1 {
            0..=0xffff => 1,
            0x1_0000..=0xff_ffff => 2,
            _ => 3,
        })
        .max()
        .unwrap_or(1);
    let mut out = Vec::new();
    let name = name.as_bytes();
    srec_record(&mut out, 0, 0, &name[..name.len().min(40)]);
    for piece in pieces {
        let data = bytes(elf, piece)?;
        for (index, chunk) in data.chunks(16).enumerate() {
            srec_record(&mut out, kind, piece.lma + index as u64 * 16, chunk);
        }
    }
    srec_record(&mut out, 10 - kind, entry, &[]);
    Ok(out)
}

fn bytes<'a>(elf: &'a [u8], piece: &Piece) -> Result<&'a [u8]> {
    let start = usize::try_from(piece.offset).context("section offset exceeds address space")?;
    let size = usize::try_from(piece.size).context("section size exceeds address space")?;
    elf.get(start..start + size)
        .context("loaded section extends past the staged ELF file")
}

/// The staged ELF's entry point.
pub fn entry(elf: &[u8]) -> u64 {
    let little = elf.get(5) == Some(&1);
    let read = |range: std::ops::Range<usize>| {
        let mut bytes = [0u8; 8];
        let source = elf.get(range).unwrap_or_default();
        let len = source.len();
        if little {
            bytes[..len].copy_from_slice(source);
            u64::from_le_bytes(bytes)
        } else {
            bytes[8 - len..].copy_from_slice(source);
            u64::from_be_bytes(bytes)
        }
    };
    if elf.get(4) == Some(&2) {
        read(24..32)
    } else {
        read(24..28)
    }
}

/// Replace the staged ELF at `path` with its records.
pub fn write(
    path: &Path,
    srec_name: Option<&str>,
    files: &[FileRef<'_>],
    outsecs: &[OutputSection],
    placements: &[&mut [Placement]],
) -> Result<()> {
    let elf = std::fs::read(path).with_context(|| format!("re-reading {}", path.display()))?;
    let pieces = pieces(files, outsecs, placements);
    let entry = entry(&elf);
    let records = match srec_name {
        Some(name) => srec(&elf, &pieces, entry, name)?,
        None => ihex(&elf, &pieces, entry)?,
    };
    std::fs::write(path, records).with_context(|| format!("writing {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::{Piece, ihex, srec};

    #[test]
    fn records_match_binutils() {
        // Records GNU ld wrote for a two-byte `.text` at 0x400000.
        let elf = [0xeb, 0xfe];
        let pieces = [Piece {
            lma: 0x40_0000,
            offset: 0,
            size: 2,
        }];
        let text = String::from_utf8(ihex(&elf, &pieces, 0x40_0000).unwrap()).unwrap();
        assert_eq!(
            text,
            ":020000040040BA\r\n:02000000EBFE15\r\n:0400000500400000B7\r\n:00000001FF\r\n"
        );
        let text = String::from_utf8(srec(&elf, &pieces, 0x40_0000, "hx.srec").unwrap()).unwrap();
        assert_eq!(
            text,
            "S00A000068782E737265633A\r\nS206400000EBFED0\r\nS804400000BB\r\n"
        );
    }
}
