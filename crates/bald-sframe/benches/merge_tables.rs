//! Complete relocatable merging; fixture cloning and output destruction are untimed.
use bald_sframe::merge_relocatable;
use std::{
    hint::black_box,
    time::{Duration, Instant},
};

fn put32(bytes: &mut [u8], at: usize, value: u32, be: bool) {
    bytes[at..at + 4].copy_from_slice(&if be {
        value.to_be_bytes()
    } else {
        value.to_le_bytes()
    });
}

fn fixture(counts: &[usize], be: bool) -> (Vec<u8>, Vec<u64>) {
    let mut bytes = Vec::new();
    let mut relocs = Vec::new();
    for (group, &count) in counts.iter().enumerate() {
        bytes.resize(bytes.len().next_multiple_of(8), 0);
        let start = bytes.len();
        bytes.resize(start + 28 + count * 23, 0);
        let table = &mut bytes[start..];
        table[..2].copy_from_slice(&if be {
            0xdee2u16.to_be_bytes()
        } else {
            0xdee2u16.to_le_bytes()
        });
        table[2..7].copy_from_slice(&[2, 2, 3, 0, 0xf8]);
        for (at, value) in [
            (8, count),
            (12, count),
            (16, count * 3),
            (20, 0),
            (24, count * 20),
        ] {
            put32(table, at, value as u32, be);
        }
        for i in 0..count {
            let at = 28 + i * 20;
            put32(table, at + 4, (i % 127 + 1) as u32, be);
            put32(table, at + 8, (i * 3) as u32, be);
            put32(table, at + 12, 1, be);
            let fre = 28 + count * 20 + i * 3;
            table[fre..fre + 3].copy_from_slice(&[0, 3, (i + group) as u8]);
            relocs.push((start + at) as u64);
        }
    }
    (bytes, relocs)
}

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("large");
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(50);
    let counts = match case {
        "single" => vec![1],
        "small" => vec![16],
        "many" | "many-reversed" | "many-shuffled" | "many-late" | "many-sparse"
        | "many-repeat" | "many-big-endian" | "many-no-relocs" => vec![256; 256],
        "uneven" => vec![1, 32_768, 16, 32_751],
        _ => vec![65_536],
    };
    let be = case.ends_with("big-endian");
    let (input, mut offsets) = fixture(&counts, be);
    match case {
        "reversed" | "many-reversed" => offsets.reverse(),
        "shuffled" | "many-shuffled" => {
            let mut seed = 0x12345678u64;
            for i in (1..offsets.len()).rev() {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                offsets.swap(i, seed as usize % (i + 1));
            }
        }
        "no-relocs" | "many-no-relocs" => offsets.clear(),
        "many-late" => {
            let len = offsets.len();
            offsets.swap(len - 2, len - 1);
        }
        "many-sparse" => offsets = offsets.into_iter().step_by(4096).collect(),
        "many-repeat" => {
            offsets = offsets
                .into_iter()
                .flat_map(|r| [r, r + 1, r + 19])
                .collect()
        }
        _ => {}
    }
    let mut elapsed = Duration::ZERO;
    let mut fingerprint = 0u64;
    for _ in 0..iterations {
        let mut bytes = input.clone();
        let mut relocs = offsets.clone();
        let start = Instant::now();
        let ok = merge_relocatable(black_box(&mut bytes), be, black_box(&mut relocs));
        elapsed += start.elapsed();
        assert!(ok);
        fingerprint = bytes.iter().fold(0u64, |h, &b| {
            h.wrapping_mul(0x100000001b3).wrapping_add(u64::from(b))
        });
        for offset in &relocs {
            fingerprint = fingerprint
                .wrapping_mul(0x100000001b3)
                .wrapping_add(*offset);
        }
        black_box((bytes, relocs));
    }
    println!(
        "{{\"ns\":{},\"fdes\":{},\"tables\":{},\"relocs\":{},\"fingerprint\":{fingerprint}}}",
        elapsed.as_nanos(),
        counts.iter().sum::<usize>(),
        counts.len(),
        offsets.len()
    );
}
