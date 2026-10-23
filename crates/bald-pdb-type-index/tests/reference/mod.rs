// Frozen implementation from 68221ac8c for differential checks.
//! A type stream's records indexed in parallel, from the block offsets its
//! hash stream keeps (an entry at every 8 KiB of records): a big PDB's type
//! stream holds millions of records, which one serial walk takes hundreds
//! of milliseconds over.
use anyhow::Result;
use bald_codeview_types::{FIRST, Records, record_iter, u32_at};
use rayon::prelude::*;

/// `Records::from_stream`, indexed in parallel when `hashes` (the stream's
/// hash stream) has block offsets that agree with the records.
pub fn records(bytes: Vec<u8>, hashes: &[u8]) -> Result<Records> {
    match offsets(&bytes, hashes) {
        Some(offsets) => {
            let mut bytes = bytes;
            bytes[..56].fill(0);
            Ok(Records { bytes, offsets })
        }
        None => Records::from_stream(bytes),
    }
}

/// Each record's offset in the stream, or none when the header or block
/// offsets don't describe the records exactly.
fn offsets(bytes: &[u8], hashes: &[u8]) -> Option<Vec<u32>> {
    let field = |at| u32_at(bytes, at).ok();
    if field(4)? != 56 || field(8)? != FIRST || bytes.len() > u32::MAX as usize {
        return None;
    }
    let count = field(12)?.checked_sub(FIRST)? as usize;
    let payload = bytes.get(56..)?;
    if payload.len() != field(16)? as usize {
        return None;
    }
    let (at, len) = (field(40)? as usize, field(44)? as usize);
    let pairs: Vec<(usize, usize)> = hashes
        .get(at..at.checked_add(len)?)?
        .as_chunks::<8>()
        .0
        .iter()
        .map(|pair| {
            let index = u32::from_le_bytes(pair[..4].try_into().unwrap());
            let offset = u32::from_le_bytes(pair[4..].try_into().unwrap());
            (index.wrapping_sub(FIRST) as usize, offset as usize)
        })
        .collect();
    // Blocks start at the first record and only move forward.
    if pairs.first() != Some(&(0, 0))
        || pairs
            .windows(2)
            .any(|w| w[1].0 <= w[0].0 || w[1].1 <= w[0].1)
        || pairs.last()?.0 >= count.max(1)
        || pairs.last()?.1 >= payload.len().max(1)
    {
        return None;
    }
    let ends = pairs
        .iter()
        .skip(1)
        .copied()
        .chain(std::iter::once((count, payload.len())));
    let blocks: Vec<((usize, usize), (usize, usize))> = pairs.iter().copied().zip(ends).collect();
    let indexed: Option<Vec<Vec<u32>>> = blocks
        .par_iter()
        .map(|&((first, start), (next, end))| {
            let mut offsets = Vec::with_capacity(next - first);
            let mut at = start;
            for record in record_iter(payload.get(start..end)?) {
                offsets.push(u32::try_from(56 + at).ok()?);
                at += record.ok()?.len();
            }
            (offsets.len() == next - first && at == end).then_some(offsets)
        })
        .collect();
    let offsets: Vec<u32> = indexed?.concat();
    (offsets.len() == count).then_some(offsets)
}
