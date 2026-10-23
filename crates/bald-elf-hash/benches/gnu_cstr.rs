//! Hash batches of bounded C strings; fixtures and fingerprinting are untimed.
use bald_elf_hash::gnu_hash_cstr;
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("24");
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(500);
    let storage: Vec<Vec<u8>> = (0..4096)
        .map(|i| {
            let length = match case {
                "mixed" => [0, 1, 3, 5, 6, 8, 11, 17, 24, 64, 128, 256][i % 12],
                "unterminated" => 96,
                "unaligned" => 24,
                "empty" => 0,
                _ => case.parse().unwrap(),
            };
            let prefix = if case == "unaligned" { i % 8 } else { 0 };
            let suffix = if matches!(case, "empty" | "unterminated") {
                0
            } else {
                65
            };
            let mut bytes = vec![0x5a; prefix + length + suffix];
            for j in 0..length {
                bytes[prefix + j] = ((i * 73 + j * 19) % 63 + 64) as u8;
            }
            if suffix != 0 {
                bytes[prefix + length] = 0;
            }
            bytes
        })
        .collect();
    let names: Vec<&[u8]> = storage
        .iter()
        .enumerate()
        .map(|(i, bytes)| &bytes[if case == "unaligned" { i % 8 } else { 0 }..])
        .collect();
    let fingerprint = names.iter().fold(0u64, |h, name| {
        h.wrapping_mul(0x100000001b3)
            .wrapping_add(u64::from(gnu_hash_cstr(name)))
    });
    for name in &names {
        black_box(gnu_hash_cstr(black_box(name)));
    }
    let start = Instant::now();
    for _ in 0..iterations {
        for name in &names {
            black_box(gnu_hash_cstr(black_box(name)));
        }
    }
    println!(
        "{{\"ns\":{},\"names\":4096,\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}
