//! Time indexing separately from input construction, cloning and destruction.
use bald_codeview_types::Records;
use bald_pdb_type_index::records;
use rayon::ThreadPoolBuilder;
use std::{
    hint::black_box,
    time::{Duration, Instant},
};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("1-medium");
    let (threads, shape) = case.split_once('-').unwrap();
    let threads: usize = threads.parse().unwrap();
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(100);
    let count = match shape {
        "small" => 32,
        "large" => 1_048_576,
        _ => 65_536,
    };
    let mut built = Records::default();
    for i in 0..count {
        let len = if shape == "long" {
            1024
        } else {
            12 + 4 * (i % 9)
        };
        let mut record = vec![0; len];
        record[..2].copy_from_slice(&((len - 2) as u16).to_le_bytes());
        record[2..4].copy_from_slice(&0x1002u16.to_le_bytes());
        record[4..8].copy_from_slice(&(0x74 + i as u32 % 7).to_le_bytes());
        built.push(&record).unwrap();
    }
    let (bytes, mut hashes) = bald_codeview_types::stream(built, 9).unwrap();
    if shape == "fallback" {
        hashes.clear();
    }
    let pool = ThreadPoolBuilder::new()
        .num_threads(threads)
        .build()
        .unwrap();
    let (ns, fingerprint) = pool.install(|| {
        let output = records(bytes.clone(), &hashes).unwrap();
        let fingerprint = output.offsets.iter().fold(0u64, |h, &offset| {
            h.wrapping_mul(0x100000001b3)
                .wrapping_add(u64::from(offset))
        });
        let mut elapsed = Duration::ZERO;
        for _ in 0..iterations {
            let input = bytes.clone();
            let start = Instant::now();
            let output = records(black_box(input), black_box(&hashes)).unwrap();
            elapsed += start.elapsed();
            black_box(output);
        }
        (elapsed.as_nanos(), fingerprint)
    });
    println!(
        "{{\"ns\":{ns},\"records\":{count},\"threads\":{threads},\"fingerprint\":{fingerprint}}}"
    );
}
