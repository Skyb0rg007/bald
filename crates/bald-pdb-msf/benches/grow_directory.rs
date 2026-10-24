//! Grow one stream among retained PDB streams; setup and verification are untimed.
use bald_pdb_msf::msf::Reader;
use bald_pdb_msf_write::write::build_msf_with_block_size;
use std::{collections::BTreeMap, hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let count: usize = args.get(1).map(|s| s.parse().unwrap()).unwrap_or(2048);
    let size: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(128);
    let iterations: usize = args.get(3).map(|s| s.parse().unwrap()).unwrap_or(100);
    let block = 4096;
    let streams: Vec<_> = (0..count).map(|i| vec![(i % 251) as u8; size]).collect();
    let file = build_msf_with_block_size(&streams, block).unwrap();
    let reader = Reader::new(&file).unwrap();
    let updates = BTreeMap::from([(0, vec![0xa5; size + block + 19])]);
    let run = || {
        reader
            .grow_streams(black_box(&updates), Some(block as u32))
            .unwrap()
            .unwrap()
    };
    let (patch, length) = run();
    let fingerprint = patch.writes.iter().fold(length as u64, |h, (at, bytes)| {
        bytes.iter().fold(h.wrapping_add(*at as u64), |h, &b| {
            h.wrapping_mul(0x100000001b3).wrapping_add(u64::from(b))
        })
    });
    let mut expected = streams;
    expected.resize(count.max(1), Vec::new());
    expected[0].clone_from(&updates[&0]);
    let mut patched = file.clone();
    patched.resize(length, 0);
    for (at, bytes) in patch.writes {
        patched[at..at + bytes.len()].copy_from_slice(&bytes);
    }
    let checked = Reader::new(&patched).unwrap();
    checked.unaliased().unwrap();
    for (i, stream) in expected.iter().enumerate() {
        assert_eq!(checked.stream(i).unwrap().unwrap(), *stream);
    }
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(run());
    }
    println!(
        "{{\"ns\":{},\"fingerprint\":{fingerprint},\"file_bytes\":{length}}}",
        start.elapsed().as_nanos()
    );
}
