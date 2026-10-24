//! Scan relocated FDEs; build records outside the timer.
use bald_macho_unwind::fde_offsets;
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("local");
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(100);
    let groups = if case == "small" { 1 } else { 4096 };
    let mut bytes = Vec::new();
    let mut cies = Vec::new();
    let mut expected = Vec::new();
    for _ in 0..groups {
        cies.push(bytes.len());
        let body = [1, b'z', b'R', 0, 1, 0x78, 30, 1, 0x1b, 0, 0, 0];
        bytes.extend_from_slice(&16u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend(body);
        for j in 0..16 {
            let at = bytes.len();
            let cie = if case == "fallback" && j % 2 == 0 {
                cies[0]
            } else {
                *cies.last().unwrap()
            };
            bytes.extend_from_slice(&12u32.to_le_bytes());
            bytes.extend_from_slice(&((at + 4 - cie) as u32).to_le_bytes());
            bytes.extend_from_slice(&256i32.to_le_bytes());
            bytes.extend_from_slice(&4u32.to_le_bytes());
            expected.push((at as u32, at as u64 + 8 + 256));
        }
        bytes.extend_from_slice(&0u32.to_le_bytes());
    }
    let output = fde_offsets(&bytes, 0);
    assert_eq!(output.len(), expected.len());
    for (fde, &(offset, address)) in output.iter().zip(&expected) {
        assert_eq!((fde.offset, fde.address, fde.length), (offset, address, 4));
    }
    let fingerprint = output
        .iter()
        .fold(0u64, |h, f| h.wrapping_mul(31).wrapping_add(f.address));
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(fde_offsets(black_box(&bytes), black_box(0)));
    }
    println!(
        "case={case} iterations={iterations} ns={} fingerprint={fingerprint}",
        start.elapsed().as_nanos()
    );
}
