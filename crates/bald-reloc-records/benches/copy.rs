//! Full table materialization, including allocation, copying and destruction.
use bald_elf_abi::Rela;
use bald_reloc_records::{CompactRela, Relocations};
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("65536-compact");
    let (count, mode) = case.split_once('-').unwrap();
    let count: usize = count.parse().unwrap();
    assert!(matches!(mode, "full" | "compact" | "wide"));
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(100);
    let mut state = 0x0078_324a_bc91_u64;
    let full: Vec<_> = (0..count)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            Rela {
                r_offset: if mode == "wide" {
                    state
                } else {
                    u64::from(state as u32)
                },
                r_info: state.rotate_left(17),
                r_addend: if mode == "wide" {
                    state as i64
                } else {
                    i64::from(state as i32)
                },
            }
        })
        .collect();
    let compact: Vec<_> = if mode == "compact" {
        full.iter()
            .map(|&r| CompactRela::encode(r).unwrap())
            .collect()
    } else {
        Vec::new()
    };
    let view = if mode == "compact" {
        Relocations::Compact(&compact)
    } else {
        Relocations::Full(&full)
    };
    let output = view.to_vec();
    assert_eq!(output.len(), full.len());
    for (a, b) in output.iter().zip(&full) {
        assert_eq!(
            (a.r_offset, a.r_info, a.r_addend),
            (b.r_offset, b.r_info, b.r_addend)
        );
    }
    let fingerprint = output
        .iter()
        .flat_map(|r| [r.r_offset, r.r_info, r.r_addend as u64])
        .fold(0u64, |h, v| h.wrapping_mul(31).wrapping_add(v));
    drop(output);
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(black_box(view).to_vec());
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"records\":{count},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}
