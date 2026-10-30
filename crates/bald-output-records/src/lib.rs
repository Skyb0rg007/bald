//! `--oformat ihex` and `--oformat srec`: the loadable image as Intel HEX or
//! Motorola S-records, written as binutils writes them. BFD gets one write
//! per input section and per run of padding between them, and starts a new
//! run of records at each, so the records here break at the same places:
//! for a link ld can make the same way, the files are byte for byte ld's.

use anyhow::{Context, Result, bail};
use bald_elf_types::SHF_ALLOC;
use bald_error::implementation::integer_context as int_context;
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
        if section.flags & SHF_ALLOC == 0
            || section.is_nobits()
            || section.size == 0
            || section.inputs.binary_only()
        {
            continue;
        }
        spans.sort_unstable();
        let mut piece = |start: u64, end: u64| {
            pieces.push(Piece {
                lma: (section.lma + start).get(),
                offset: (section.offset + start).get(),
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

fn hex(out: &mut [u8], byte: u8) {
    out.copy_from_slice(&[
        DIGITS[usize::from(byte >> 4)],
        DIGITS[usize::from(byte & 15)],
    ]);
}

fn append_record(out: &mut Vec<u8>, record: &[u8]) {
    if out.capacity() - out.len() < record.len() {
        // Keep the power-of-two capacities of byte-at-a-time growth, without
        // visiting every intermediate capacity while appending a record.
        let capacity = (out.len() + record.len()).next_power_of_two();
        out.reserve(capacity - out.len());
    }
    out.extend_from_slice(record);
}

fn ihex_record(out: &mut Vec<u8>, kind: u8, address: u16, data: &[u8]) {
    // Four header bytes, at most sixteen data bytes, and a checksum.
    let mut record = [0u8; 45];
    record[0] = b':';
    let [high, low] = address.to_be_bytes();
    let fields = [data.len() as u8, high, low, kind];
    let mut sum = 0u8;
    for (digits, byte) in record[1..9].as_chunks_mut::<2>().0.iter_mut().zip(fields) {
        hex(digits, byte);
        sum = sum.wrapping_add(byte);
    }
    let end = 9 + 2 * data.len();
    for (digits, &byte) in record[9..end].as_chunks_mut::<2>().0.iter_mut().zip(data) {
        hex(digits, byte);
        sum = sum.wrapping_add(byte);
    }
    hex(&mut record[end..end + 2], sum.wrapping_neg());
    record[end + 2..end + 4].copy_from_slice(b"\r\n");
    append_record(out, &record[..end + 4]);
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
    // The S0 filename is capped at forty bytes; data records carry sixteen.
    let mut record = [0u8; 96];
    record[0] = b'S';
    record[1] = b'0' + kind;
    let address_bytes = match kind {
        3 | 7 => 4,
        2 | 8 => 3,
        _ => 2,
    };
    let count = (address_bytes + data.len() + 1) as u8;
    hex(&mut record[2..4], count);
    let mut sum = count;
    let mut end = 4;
    for shift in (0..address_bytes).rev() {
        let byte = (address >> (shift * 8)) as u8;
        hex(&mut record[end..end + 2], byte);
        end += 2;
        sum = sum.wrapping_add(byte);
    }
    for &byte in data {
        hex(&mut record[end..end + 2], byte);
        end += 2;
        sum = sum.wrapping_add(byte);
    }
    hex(&mut record[end..end + 2], !sum);
    record[end + 2..end + 4].copy_from_slice(b"\r\n");
    append_record(out, &record[..end + 4]);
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
    let start = usize::try_from(piece.offset)
        .map_err(|e| int_context(e, "section offset exceeds address space"))?;
    let size = usize::try_from(piece.size)
        .map_err(|e| int_context(e, "section size exceeds address space"))?;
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

/// GNU's symbolsrec target adds a textual symbol prelude to ordinary S-records.
pub fn write_symbols(
    path: &Path,
    name: &str,
    files: &[FileRef<'_>],
    outsecs: &[OutputSection],
    placements: &[&mut [Placement]],
    symbols: &bald_layout_types::SymtabPlan<'_>,
    order: &[bald_layout_merge_types::OutputSectionId],
    tls: Option<&bald_layout_types::TlsInfo>,
) -> Result<()> {
    use std::io::Write as _;
    let elf = std::fs::read(path)?;
    let mut records = Vec::new();
    writeln!(records, "$$ {name}\r")?;
    for (symbol, name) in symbols
        .local_chunks
        .iter()
        .flat_map(|chunk| chunk.iter())
        .chain(symbols.global_syms.iter())
    {
        if !name.is_empty()
            && !name.starts_with(b".")
            && !matches!(
                symbol.sym_type(),
                bald_elf_types::STT_FILE | bald_elf_types::STT_SECTION
            )
        {
            records.extend_from_slice(b"  ");
            records.extend_from_slice(name);
            let index = if symbol.st_shndx == bald_elf_types::SHN_XINDEX {
                symbol.st_name as usize
            } else {
                symbol.st_shndx as usize
            };
            let value = order
                .get(index.wrapping_sub(1))
                .filter(|_| {
                    index != 0
                        && (symbol.st_shndx < bald_elf_types::SHN_LORESERVE
                            || symbol.st_shndx == bald_elf_types::SHN_XINDEX)
                })
                .map_or(symbol.st_value, |id| {
                    let section = &outsecs[id.index()];
                    let address = symbol.st_value.wrapping_add(
                        if symbol.sym_type() == bald_elf_types::STT_TLS {
                            tls.map_or(0, |tls| tls.vaddr)
                        } else {
                            0
                        },
                    );
                    section
                        .lma
                        .get()
                        .wrapping_add(address.wrapping_sub(section.addr))
                });
            writeln!(records, " ${value:x}\r")?;
        }
    }
    records.extend_from_slice(b"$$ \r\n");
    records.extend_from_slice(&srec(
        &elf,
        &pieces(files, outsecs, placements),
        entry(&elf),
        name,
    )?);
    std::fs::write(path, records)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Piece, ihex, srec};

    fn reference_record(prefix: &str, fields: &[u8], checksum: u8) -> Vec<u8> {
        let mut text = prefix.to_owned();
        for byte in fields.iter().chain(std::iter::once(&checksum)) {
            text.push_str(&format!("{byte:02X}"));
        }
        text.push_str("\r\n");
        text.into_bytes()
    }

    #[test]
    fn record_buffers_match_independent_hex_and_checksum_encoding() {
        for seed in 0..=255u8 {
            let data: Vec<_> = (0..40u8)
                .map(|i| seed.wrapping_add(i.wrapping_mul(73)))
                .collect();
            for len in 0..=16 {
                for kind in 0..=5 {
                    let address = u16::from(seed) * 257;
                    let mut fields = vec![len as u8, seed, seed, kind];
                    fields.extend_from_slice(&data[..len]);
                    let sum = fields.iter().fold(0u8, |sum, b| sum.wrapping_add(*b));
                    let mut output = Vec::new();
                    super::ihex_record(&mut output, kind, address, &data[..len]);
                    assert_eq!(output, reference_record(":", &fields, sum.wrapping_neg()));
                }
            }
            for kind in [0, 1, 2, 3, 7, 8, 9] {
                let width = match kind {
                    3 | 7 => 4,
                    2 | 8 => 3,
                    _ => 2,
                };
                for len in 0..=if kind == 0 { 40 } else { 16 } {
                    let address = u64::from(seed) * 0x0101_0101;
                    let mut fields = vec![(width + len + 1) as u8];
                    fields.extend_from_slice(&address.to_be_bytes()[8 - width..]);
                    fields.extend_from_slice(&data[..len]);
                    let sum = fields.iter().fold(0u8, |sum, b| sum.wrapping_add(*b));
                    let mut output = Vec::new();
                    super::srec_record(&mut output, kind, address, &data[..len]);
                    assert_eq!(output, reference_record(&format!("S{kind}"), &fields, !sum));
                }
            }
        }
    }

    #[test]
    fn srec_header_truncates_long_names_at_forty_bytes() {
        for len in [0, 1, 39, 40, 41, 80] {
            let name = "x".repeat(len);
            let output = srec(&[], &[], 0, &name).unwrap();
            let mut fields = vec![(len.min(40) + 3) as u8, 0, 0];
            fields.extend_from_slice(&name.as_bytes()[..len.min(40)]);
            let sum = fields.iter().fold(0u8, |sum, b| sum.wrapping_add(*b));
            let mut expected = reference_record("S0", &fields, !sum);
            expected.extend_from_slice(b"S9030000FC\r\n");
            assert_eq!(output, expected);
        }
    }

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
