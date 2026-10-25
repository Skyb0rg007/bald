//! Complete archive writing and destruction; inputs and output checks are untimed.
use bald_pe_implib_archive::write_named;
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let count: usize = args.get(1).map(|s| s.parse().unwrap()).unwrap_or(8192);
    let named: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(count);
    let shape = args.get(3).map(String::as_str).unwrap_or("tail");
    let body_size: usize = args.get(4).map(|s| s.parse().unwrap()).unwrap_or(64);
    let iterations: usize = args.get(5).map(|s| s.parse().unwrap()).unwrap_or(10);
    assert!(named <= count);
    let members: Vec<_> = (0..count)
        .map(|i| vec![i as u8; body_size + i % 2])
        .collect();
    let mut names: Vec<_> = (0..named)
        .map(|i| {
            let index = match shape {
                "spread" => i * count / named,
                "duplicates" => count - named + i / 2,
                "outside" => count + i,
                _ => count - named + i,
            };
            let name = if shape == "short" {
                format!("m{i:08x}.o")
            } else {
                format!("object_member_with_long_name_{i:08x}.o")
            };
            (index, name)
        })
        .collect();
    if shape == "reverse" {
        names.reverse();
    } else if shape == "shuffle" {
        names.sort_by_key(|(index, _)| (*index as u64).wrapping_mul(0x9e3779b97f4a7c15));
    }
    let symbols: Vec<_> = (0..count)
        .map(|i| (format!("symbol_{i:08x}").into_bytes(), i))
        .collect();
    let run = || {
        write_named(
            black_box(b"example.dll"),
            black_box(&members),
            black_box(&names),
            black_box(&symbols),
        )
        .unwrap()
    };
    let archive = run();
    if let Some(path) = args.get(6) {
        std::fs::write(path, &archive).unwrap();
    }
    let fingerprint = archive.iter().fold(0u64, |h, &b| {
        h.wrapping_mul(0x100000001b3).wrapping_add(u64::from(b))
    });
    let bytes = archive.len();
    drop(archive);
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(run());
    }
    println!(
        "{{\"ns\":{},\"bytes\":{bytes},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}
