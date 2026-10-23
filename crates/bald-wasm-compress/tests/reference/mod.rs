// Frozen implementation from d4296c340 for differential checks.
//! Rewrite indexed operands and relocation padding in original coordinates.

use anyhow::{Context, Result, ensure};
use bald_wasm_binary::binary::{Reader, sint, uint_bytes};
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

pub type Edit = (usize, usize, Vec<u8>);

// Keep decoded ULEB32 values inline until emission. Other edits retain their
// existing byte representation, including signed/memory64 and index growth.
enum Encoding {
    U32(u32),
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
        } else {
            let mut encoded = vec![];
            if r.width() == 10 {
                if r.signed() {
                    bald_binary_write::write_sleb128(&mut encoded, reader.i64()?);
                } else {
                    bald_binary_write::write_uleb128(&mut encoded, reader.u64()?);
                }
            } else {
                sint(&mut encoded, reader.i32()?);
            }
            Encoding::Bytes(encoded)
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
