//! Compact-unwind encoding, including allocation and destruction; setup is untimed.
use bald_macho_unwind::{UnwindEntry, encode, section_size};
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("medium-sparse");
    let (size, shape) = case.split_once('-').unwrap();
    let count = match size {
        "small" => 32,
        "medium" => 65_536,
        "large" => 1_048_576,
        _ => panic!("unknown size"),
    };
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(50);
    let entries: Vec<_> = (0..count)
        .map(|i| UnwindEntry {
            func_off: i * 16,
            encoding: 0x0100_0000
                | ((i % 3) << 28)
                | if shape == "dense" || (shape == "sparse" && i % 19 == 0) {
                    0x4000_0000
                } else {
                    0
                },
            lsda_off: match shape {
                "none" => None,
                "dense" => Some(0x4000_0000 + i * 8),
                "sparse" => (i % 19 == 0).then_some(0x4000_0000 + i * 8),
                _ => panic!("unknown shape"),
            },
        })
        .collect();
    let personalities = [0x2000_0000, 0x2000_0008, 0x2000_0010];
    let end = count * 16;
    let output = encode(&entries, &personalities, end).unwrap();
    assert_eq!(
        output.len(),
        section_size(
            entries.len(),
            entries.iter().filter(|e| e.lsda_off.is_some()).count(),
            personalities.len()
        )
        .unwrap()
    );
    let fingerprint = output.iter().fold(0u64, |h, &b| {
        h.wrapping_mul(0x100000001b3).wrapping_add(u64::from(b))
    });
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(
            encode(
                black_box(&entries),
                black_box(&personalities),
                black_box(end),
            )
            .unwrap(),
        );
    }
    println!(
        "case={case} iterations={iterations} ns={} entries={count} bytes={} fingerprint={fingerprint}",
        start.elapsed().as_nanos(),
        output.len()
    );
}
