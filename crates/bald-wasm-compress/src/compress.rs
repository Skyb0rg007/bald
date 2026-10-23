//! Rewrite indexed operands and relocation padding in original coordinates.
pub mod locations;

use anyhow::{Context, Result, ensure};
use bald_wasm_binary::binary::{Reader, uint_bytes};
use bald_wasm_object::object::Reloc;

#[derive(Default)]
pub struct Location {
    pub start: u32,
    // Original end offset and cumulative bytes removed (negative for growth).
    removed: Box<[(usize, i64)]>,
}
impl Location {
    pub fn address(&self, addend: i64) -> Result<u64> {
        address(self.start, &self.removed, addend)
    }
}
fn address(start: u32, removed: &[(usize, i64)], addend: i64) -> Result<u64> {
    let removed = if addend < 0 {
        0
    } else {
        let end = removed.partition_point(|&(end, _)| end <= addend as usize);
        end.checked_sub(1).map_or(0, |i| removed[i].1)
    };
    (i128::from(start) + i128::from(addend) - removed as i128)
        .try_into()
        .context("function offset relocation overflow")
}

#[cfg(test)]
fn body(bytes: &[u8], relocs: &[Reloc]) -> Result<(Vec<u8>, Location)> {
    rewrite(bytes, relocs.iter().cloned(), vec![], true)
}

pub type Edit = (usize, usize, Vec<u8>);

// Keep decoded relocation values inline until emission, avoiding a temporary
// allocation per signed or memory64 operand. Caller-supplied edits own bytes.
enum Encoding {
    U32(u32),
    U64(u64),
    Signed(i64),
    Bytes(Vec<u8>),
}

pub fn rewrite(
    bytes: &[u8],
    relocs: impl IntoIterator<Item = Reloc>,
    edits: Vec<Edit>,
    compress: bool,
) -> Result<(Vec<u8>, Location)> {
    let mut edits: Vec<_> = edits
        .into_iter()
        .map(|(start, end, bytes)| (start, end, Encoding::Bytes(bytes)))
        .collect();
    for r in relocs.into_iter().filter(|_| compress) {
        if matches!(r.width(), 4 | 8) {
            continue;
        }
        let end = r
            .offset
            .checked_add(r.width())
            .context("invalid compression relocation range")?;
        let input = bytes
            .get(r.offset..end)
            .context("invalid compression relocation range")?;
        let mut reader = Reader::new(input);
        let encoded = if r.width() != 10 && !r.signed() {
            Encoding::U32(reader.u32()?)
        } else if r.width() == 10 {
            if r.signed() {
                Encoding::Signed(reader.i64()?)
            } else {
                Encoding::U64(reader.u64()?)
            }
        } else {
            Encoding::Signed(i64::from(reader.i32()?))
        };
        reader.finish()?;
        edits.push((r.offset, end, encoded));
    }
    edits.sort_by_key(|e| e.0);
    let mut out = Vec::with_capacity(bytes.len());
    let mut removed = Vec::with_capacity(edits.len());
    let mut previous = 0;
    for (start, end, encoded) in edits {
        ensure!(
            start >= previous && end >= start && end <= bytes.len(),
            "invalid compression relocation range"
        );
        out.extend_from_slice(&bytes[previous..start]);
        match encoded {
            Encoding::U32(value) => {
                let (bytes, len) = uint_bytes(value);
                out.extend_from_slice(&bytes[..len]);
            }
            Encoding::U64(value) => bald_binary_write::write_uleb128(&mut out, value),
            Encoding::Signed(value) => bald_binary_write::write_sleb128(&mut out, value),
            Encoding::Bytes(bytes) => out.extend_from_slice(&bytes),
        }
        previous = end;
        removed.push((previous, previous as i64 - out.len() as i64));
    }
    out.extend_from_slice(&bytes[previous..]);
    Ok((
        out,
        Location {
            start: 0,
            removed: removed.into_boxed_slice(),
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn reloc(kind: u8, offset: usize) -> Reloc {
        Reloc {
            kind,
            offset,
            index: 0,
            addend: 0,
        }
    }
    #[test]
    fn growth_and_compression_share_original_coordinates() {
        let bytes = [0, 0, 0x80, 0x80, 0x80, 0x80, 0, 0x0b];
        let edits = vec![(1, 2, vec![0x80, 1])];
        let (out, location) = rewrite(&bytes, [reloc(0, 2)], edits.clone(), true).unwrap();
        assert_eq!(out, [0, 0x80, 1, 0, 0x0b]);
        assert_eq!(location.address(1).unwrap(), 1);
        assert_eq!(location.address(2).unwrap(), 3);
        assert_eq!(location.address(7).unwrap(), 4);
        assert_eq!(location.address(8).unwrap(), 5);
        let (out, mut location) = rewrite(&bytes, [], edits, false).unwrap();
        assert_eq!(out.len(), bytes.len() + 1);
        assert_eq!(location.address(8).unwrap(), 9);
        location.start = 100;
        assert_eq!(location.address(-1).unwrap(), 99);
        assert!(rewrite(&bytes, [reloc(0, 2)], vec![(2, 3, vec![0])], true).is_err());
    }
    #[test]
    fn signed_unsigned_and_unsorted_offsets() {
        let bytes = [
            0x41, 0xff, 0xff, 0xff, 0xff, 0x7f, 0x10, 0x80, 0x81, 0x80, 0x80, 0, 0x0b,
        ];
        let (out, mut location) = body(&bytes, &[reloc(0, 7), reloc(4, 1)]).unwrap();
        assert_eq!(out, [0x41, 0x7f, 0x10, 0x80, 1, 0x0b]);
        location.start = 10;
        assert_eq!(location.address(6).unwrap(), 12);
        assert_eq!(location.address(12).unwrap(), 15);
        assert_eq!(location.address(13).unwrap(), 16);
    }
    #[test]
    fn compresses_memory64_operands_without_losing_high_bits() {
        for (kind, value) in [
            (14, u64::MAX),
            (15, 1u64 << 32),
            (15, 1u64 << 63),
            (25, 128),
        ] {
            let mut bytes = vec![0x42];
            for i in 0..10 {
                bytes.push(((value >> (i * 7)) & 127) as u8 | if i < 9 { 128 } else { 0 });
            }
            if reloc(kind, 1).signed() && value >> 63 != 0 {
                bytes[10] |= 0x7e;
            }
            bytes.push(0x0b);
            let (out, location) = body(&bytes, &[reloc(kind, 1)]).unwrap();
            let mut reader = Reader::new(&out[1..out.len() - 1]);
            let actual = if reloc(kind, 1).signed() {
                reader.i64().unwrap() as u64
            } else {
                reader.u64().unwrap()
            };
            assert_eq!(actual, value);
            assert_eq!(location.address(12).unwrap(), out.len() as u64);
        }
    }
    #[test]
    fn compressed_u32_operands_preserve_width_boundaries_and_offsets() {
        for value in [
            0,
            1,
            127,
            128,
            16383,
            16384,
            (1 << 21) - 1,
            1 << 21,
            (1 << 28) - 1,
            1 << 28,
            u32::MAX,
        ] {
            let mut input = vec![0x10];
            for group in 0..5 {
                input
                    .push(((value >> (group * 7)) & 0x7f) as u8 | if group < 4 { 0x80 } else { 0 });
            }
            input.push(0x0b);
            let (output, location) = body(&input, &[reloc(0, 1)]).unwrap();
            let mut expected = vec![0x10];
            bald_wasm_binary::binary::uint(&mut expected, value);
            expected.push(0x0b);
            assert_eq!(output, expected);
            assert_eq!(location.address(1).unwrap(), 1);
            assert_eq!(location.address(6).unwrap(), (expected.len() - 1) as u64);
            assert_eq!(location.address(7).unwrap(), expected.len() as u64);
        }
        // The fifth byte may carry only four payload bits for a u32.
        assert!(body(&[0x80, 0x80, 0x80, 0x80, 0x10], &[reloc(0, 0)]).is_err());
    }

    #[test]
    fn leaves_unrelocated_padding_and_fixed_fields_alone() {
        let bytes = [0x80, 0x80, 0x80, 0x80, 0, 1, 2, 3, 4];
        assert_eq!(body(&bytes, &[reloc(5, 5)]).unwrap().0, bytes);
        assert!(body(&bytes, &[reloc(0, 6)]).is_err());
    }
}
