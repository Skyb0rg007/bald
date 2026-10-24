//! Paired saved-GSI parsing control; baseline is the pre-audit parser.
use anyhow::{Context, Result, ensure};
use bald_codeview_types::u32_at;
use bald_pdb_globals::globals::GlobalsHash;
use bald_pdb_index::index::{Entry, hash_stream};
use std::{hint::black_box, time::Instant};
const GSI_BUCKETS: usize = 4096;
fn baseline(gsi: &[u8]) -> Result<Vec<Vec<u32>>> {
    ensure!(u32_at(gsi, 0)? == u32::MAX, "unsupported globals hash");
    let size = u32_at(gsi, 8)? as usize;
    let records = gsi.get(16..16 + size).context("truncated globals hash")?;
    let offsets: Vec<u32> = records
        .as_chunks::<8>()
        .0
        .iter()
        .map(|entry| {
            u32::from_le_bytes(entry[..4].try_into().unwrap())
                .checked_sub(1)
                .context("invalid globals hash entry")
        })
        .collect::<Result<_>>()?;
    let bitmap = 16 + size;
    let mut starts = bitmap + 516;
    let mut buckets = vec![Vec::new(); GSI_BUCKETS];
    let mut present = Vec::new();
    for (b, bucket) in buckets.iter_mut().enumerate() {
        if u32_at(gsi, bitmap + b / 32 * 4)? & (1 << (b % 32)) != 0 {
            present.push((b, u32_at(gsi, starts)? as usize / 12));
            starts += 4;
        }
        let _ = bucket;
    }
    for (i, &(b, first)) in present.iter().enumerate() {
        let last = present.get(i + 1).map_or(offsets.len(), |next| next.1);
        buckets[b] = offsets
            .get(first..last)
            .context("invalid globals hash bucket")?
            .to_vec();
    }
    Ok(buckets)
}

fn main() {
    for count in [0, 32, 16384, 262144] {
        let names: Vec<_> = (0..count).map(|i| format!("scope::{i}")).collect();
        let entries: Vec<_> = names
            .iter()
            .enumerate()
            .map(|(i, n)| Entry {
                name: n.as_bytes(),
                offset: (i * 4) as u32,
            })
            .collect();
        let bytes = hash_stream(&entries).unwrap();
        let mut times = [Vec::new(), Vec::new()];
        for pair in 0..31 {
            for side in [pair % 2, 1 - pair % 2] {
                let start = Instant::now();
                for _ in 0..50 {
                    if side == 0 {
                        black_box(baseline(black_box(&bytes)).unwrap());
                    } else {
                        black_box(GlobalsHash::parse(black_box(&bytes)).unwrap());
                    }
                }
                times[side].push(start.elapsed().as_nanos());
            }
        }
        for time in &mut times {
            time.sort();
        }
        println!(
            "entries={count} baseline_ns={} candidate_ns={} ratio={:.5}",
            times[0][15] / 50,
            times[1][15] / 50,
            times[1][15] as f64 / times[0][15] as f64
        );
    }
}
