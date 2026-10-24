//! PDB name comparisons, with fixtures and fingerprints outside the timer.
use bald_pdb_index::index::compare;
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("prefix");
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(200);
    let pairs: Vec<_> = (0..4096)
        .map(|i| {
            let len = match case {
                "short" => 6,
                "8" => 8,
                "16" => 16,
                "24" => 24,
                "64" => 64,
                "mixed" => [0, 1, 6, 16, 24, 64, 256][i % 7],
                _ => 128,
            };
            let mut a: Vec<u8> = (0..len)
                .map(|j| b'A' + ((i * 17 + j * 3) % 26) as u8)
                .collect();
            if case == "nonascii" {
                a.fill(0xff);
            }
            let mut b = if case == "nonascii" {
                a.clone()
            } else {
                a.to_ascii_lowercase()
            };
            if !b.is_empty() && case != "equal" {
                let at = if case == "early" { 0 } else { len - 1 };
                b[at] = b[at].wrapping_sub(1);
            }
            (a, b)
        })
        .collect();
    let fingerprint = pairs.iter().fold(0u64, |h, (a, b)| {
        h.wrapping_mul(33)
            .wrapping_add(compare(a, b, a.is_ascii() && b.is_ascii()) as i8 as u64)
    });
    let ascii = case != "nonascii";
    let start = Instant::now();
    for _ in 0..iterations {
        for (a, b) in &pairs {
            black_box(compare(black_box(a), black_box(b), black_box(ascii)));
        }
    }
    println!(
        "{{\"ns\":{},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}
