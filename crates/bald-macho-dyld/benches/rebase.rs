//! Rebase encoding, including input copying/sorting and output destruction.
use bald_macho_dyld::{Rebase, encode_rebase};
use bald_macho_ids::OutputSegmentId;
use bald_test_support_macho::rebase::actions;
use std::{hint::black_box, time::Instant};
fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("dense");
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(100);
    let count = match case {
        "empty" => 0,
        "single" => 1,
        "small" => 16,
        _ => 65536,
    };
    let mut input: Vec<_> = (0..count)
        .map(|i| Rebase {
            seg: OutputSegmentId::from_usize_unchecked(if case == "segments" { i % 8 } else { 1 }),
            seg_off: 0x1000
                + match case {
                    "sparse" => i as u64 * 4096,
                    "clustered" => (i / 31 * 4096 + i % 31 * 8) as u64,
                    "duplicates" => (i / 3 * 8) as u64,
                    "segments" => (i / 8 * 8) as u64,
                    _ => i as u64 * 8,
                },
            auth: None,
        })
        .collect();
    if case == "reversed" {
        input.reverse();
    } else if case == "almost" {
        let len = input.len();
        input.swap(len - 2, len - 1);
    } else if case == "shuffled" {
        let mut seed = 0x12345678u64;
        for i in (1..input.len()).rev() {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            input.swap(i, seed as usize % (i + 1));
        }
    }
    let output = encode_rebase(input.clone()).unwrap();
    if let Some(path) = args.get(3) {
        std::fs::write(path, &output).unwrap();
    }
    let decoded = actions(&output);
    assert_eq!(decoded.len(), input.len());
    let fingerprint = decoded.iter().fold(0u64, |h, &(seg, off)| {
        h.wrapping_mul(31)
            .wrapping_add(u64::from(seg))
            .wrapping_mul(31)
            .wrapping_add(off)
    });
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(encode_rebase(black_box(&input).clone()).unwrap());
    }
    println!(
        "{{\"ns\":{},\"encoded_bytes\":{},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos(),
        output.len()
    );
}
