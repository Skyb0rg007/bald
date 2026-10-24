//! Rank lookups, including word/prefix loads, with generic and POPCNT code.
use bald_gc_pre::dense_idx;
use std::{hint::black_box, time::Instant};

#[inline(never)]
fn lookup(words: &[u64], ranks: &[u32], symbols: &[usize]) -> u64 {
    symbols
        .iter()
        .fold(0, |sum, &s| sum + u64::from(dense_idx(words, ranks, s)))
}
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "popcnt")]
#[inline(never)]
unsafe fn lookup_popcnt(words: &[u64], ranks: &[u32], symbols: &[usize]) -> u64 {
    symbols
        .iter()
        .fold(0, |sum, &s| sum + u64::from(dense_idx(words, ranks, s)))
}
fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args
        .get(1)
        .map(String::as_str)
        .unwrap_or("popcnt-sequential");
    let (mode, shape) = case.split_once('-').unwrap();
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(500);
    let count = if shape == "small" { 16 } else { 65_536 };
    let mut state = 0x78_324a_bc91_u64;
    let words: Vec<_> = (0..1024)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        })
        .collect();
    let mut total = 0;
    let mut ranks: Vec<_> = words
        .iter()
        .map(|w| {
            let base = total;
            total += w.count_ones();
            base
        })
        .collect();
    ranks.push(total);
    let symbols: Vec<_> = (0..count)
        .map(|i| match shape {
            "random" => {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state as usize % 65_536
            }
            "zero" => (i % 1024) * 64,
            "last" => (i % 1024) * 64 + 63,
            "sequential" | "small" => i % 65_536,
            _ => panic!("unknown shape"),
        })
        .collect();
    let run = |words: &[u64], ranks: &[u32], symbols: &[usize]| match mode {
        "generic" => lookup(words, ranks, symbols),
        #[cfg(target_arch = "x86_64")]
        "popcnt" => {
            assert!(std::arch::is_x86_feature_detected!("popcnt"));
            // SAFETY: the runtime check above establishes POPCNT support.
            unsafe { lookup_popcnt(words, ranks, symbols) }
        }
        _ => panic!("unknown mode"),
    };
    let expected: u64 = symbols
        .iter()
        .map(|&s| {
            u64::from(
                ranks[s / 64]
                    + (0..s % 64)
                        .map(|bit| ((words[s / 64] >> bit) & 1) as u32)
                        .sum::<u32>(),
            )
        })
        .sum();
    assert_eq!(run(&words, &ranks, &symbols), expected);
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(run(
            black_box(&words),
            black_box(&ranks),
            black_box(&symbols),
        ));
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"records\":{count},\"fingerprint\":{expected}}}",
        start.elapsed().as_nanos()
    );
}
