//! Build PE relocation blocks; construction and output fingerprint are untimed.
use bald_pe_write_reloc::build_reloc;
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("dense");
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(100);
    let count = if case == "single" { 1 } else { 65_536 };
    let mut sites: Vec<(u64, u16)> = (0..count)
        .map(|i| {
            let i = i as u64;
            let rva = 0x1000
                + match case {
                    "dense" | "shuffled" | "single" | "reversed" | "late-inversion" => i * 8,
                    "clustered" => i / 31 * 4096 + i % 31 * 8,
                    "sparse" => i * 4096,
                    "duplicates" => i / 3 * 8,
                    _ => panic!("unknown case"),
                };
            (rva, if i.is_multiple_of(3) { 3 } else { 10 })
        })
        .collect();
    if case == "shuffled" {
        let mut seed = 0x12345678u64;
        for i in (1..sites.len()).rev() {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            sites.swap(i, seed as usize % (i + 1));
        }
    }
    if case == "reversed" {
        sites.reverse();
    } else if case == "late-inversion" {
        let n = sites.len();
        sites.swap(n - 1, n - 2);
    }
    let output = build_reloc(&sites).unwrap();
    let fingerprint = output.iter().fold(0u64, |h, &b| {
        h.wrapping_mul(0x100000001b3).wrapping_add(u64::from(b))
    });
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(build_reloc(black_box(&sites)).unwrap());
    }
    println!(
        "{{\"ns\":{},\"sites\":{count},\"bytes\":{},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos(),
        output.len()
    );
}
