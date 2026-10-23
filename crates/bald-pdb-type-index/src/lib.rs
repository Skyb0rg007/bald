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
/// offsets don't describe the records exactly, or only one worker is available.
fn offsets(bytes: &[u8], hashes: &[u8]) -> Option<Vec<u32>> {
    let field = |at| u32_at(bytes, at).ok();
    if field(4)? != 56 || field(8)? != FIRST || bytes.len() > u32::MAX as usize {
        return None;
    }
    let count = field(12)?.checked_sub(FIRST)? as usize;
    let payload = bytes.get(56..)?;
    if payload.len() != field(16)? as usize || count > payload.len() / 4 {
        return None;
    }
    // With one worker the serial walk avoids block setup and scheduling.
    if rayon::current_num_threads() == 1 {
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
    // Block record counts partition the final table. Lend each worker its
    // disjoint slice instead of allocating and concatenating per-block tables.
    let mut offsets = Vec::<u32>::with_capacity(count);
    let mut remaining = &mut offsets.spare_capacity_mut()[..count];
    let blocks: Vec<_> = pairs
        .iter()
        .copied()
        .zip(ends)
        .map(|((first, start), (next, end))| {
            let (block, rest) = std::mem::take(&mut remaining).split_at_mut(next - first);
            remaining = rest;
            (start, end, block)
        })
        .collect();
    blocks
        .into_par_iter()
        .try_for_each(|(start, end, offsets)| {
            let mut at = start;
            let mut written = 0;
            for record in record_iter(payload.get(start..end)?) {
                offsets
                    .get_mut(written)?
                    .write(u32::try_from(56 + at).ok()?);
                at += record.ok()?.len();
                written += 1;
            }
            (written == offsets.len() && at == end).then_some(())
        })?;
    // SAFETY: the monotonic pairs partition 0..count into disjoint slices.
    // Every worker filled its entire slice before returning Some(()), and
    // try_for_each joined all workers successfully before exposing the table.
    unsafe { offsets.set_len(count) };
    Some(offsets)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(i: u32) -> Vec<u8> {
        // LF_POINTER records of varied length, crossing many 8 KiB blocks.
        let len = 12 + 4 * (i % 9) as usize;
        let mut record = vec![0; len];
        record[..2].copy_from_slice(&((len - 2) as u16).to_le_bytes());
        record[2..4].copy_from_slice(&0x1002u16.to_le_bytes());
        record[4..8].copy_from_slice(&(0x74 + i % 7).to_le_bytes());
        record
    }

    #[test]
    fn parallel_offsets_match_a_serial_walk() {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(4)
            .build()
            .unwrap();
        pool.install(|| {
            let mut built = Records::default();
            for i in 0..20_000 {
                built.push(&record(i)).unwrap();
            }
            let (stream, hashes) = bald_codeview_types::stream(built, 9).unwrap();
            let serial = Records::from_stream(stream.clone()).unwrap();
            let parallel = records(stream.clone(), &hashes).unwrap();
            assert_eq!(parallel.offsets, serial.offsets);
            assert_eq!(parallel.bytes, serial.bytes);
            assert!(offsets(&stream, &hashes).is_some());
            // Offsets that disagree with the records fall back to the walk.
            let mut wrong = hashes.clone();
            let at = u32_at(&stream, 40).unwrap() as usize + 12;
            wrong[at] ^= 4;
            assert!(offsets(&stream, &wrong).is_none());
            assert_eq!(records(stream, &wrong).unwrap().offsets, serial.offsets);
        });
    }
}
