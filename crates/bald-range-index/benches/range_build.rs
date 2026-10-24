//! Complete construction; fixture generation and linear overlap oracle are untimed.
use bald_range_index::Index;
use std::{hint::black_box, time::Instant};
fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("4096-ordered");
    let (count, shape) = case.split_once('-').unwrap();
    let count: usize = count.parse().unwrap();
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(100);
    let mut ranges: Vec<_> = (0..count)
        .map(|i| {
            let range = if shape == "nested" {
                i..count * 4 - i
            } else {
                i * 8..i * 8 + 4
            };
            (range, i)
        })
        .collect();
    if shape == "native" {
        let text = std::fs::read_to_string(format!(
            "target/component-range-build-2026-10-24/native-{count}.txt"
        ))
        .unwrap();
        ranges = text
            .lines()
            .map(|line| {
                let values: Vec<usize> = line
                    .split_whitespace()
                    .map(|v| v.parse().unwrap())
                    .collect();
                (values[0]..values[1], values[2])
            })
            .collect();
        assert_eq!(ranges.len(), count);
    }
    if shape == "shuffled" {
        let mut state = 0x123456789abcdef0u64;
        for i in (1..ranges.len()).rev() {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            ranges.swap(i, state as usize % (i + 1));
        }
    }
    let index = Index::new(ranges.iter().cloned());
    let mut fingerprint = 0u64;
    for i in 0..32 {
        let start = if shape == "native" {
            ranges[i * 811 % count].0.start
        } else {
            i * count / 4
        };
        let query = start..start + 3;
        let mut expected: Vec<_> = ranges
            .iter()
            .filter(|(r, _)| r.start < query.end && query.start < r.end)
            .map(|(_, id)| *id)
            .collect();
        expected.sort_unstable();
        expected.dedup();
        let hits = index.overlapping(query);
        assert_eq!(hits, expected);
        fingerprint = hits.iter().fold(fingerprint, |h, &id| {
            h.wrapping_mul(31).wrapping_add(id as u64)
        });
    }
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(Index::new(black_box(&ranges).iter().cloned()));
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"count\":{count},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}
