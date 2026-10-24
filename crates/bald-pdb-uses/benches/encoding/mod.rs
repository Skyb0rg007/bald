//! Encode both complete use-count files and destroy them inside the timer.
use bald_pdb_uses::uses::encode;
use std::{collections::BTreeMap, hint::black_box, time::Instant};

pub fn run() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("unique-4096");
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(100);
    let (shape, count) = case.split_once('-').unwrap();
    let count: usize = count.parse().unwrap();
    let types: Vec<u16> = (0..if matches!(shape, "types" | "mixed") {
        count
    } else {
        0
    })
        .map(|i| [0, 1, 0x8000, u16::MAX][i % 4])
        .collect();
    let mut references = vec![Vec::new(); if shape == "modules" { count } else { 16 }];
    let mut state = 0x123456789abcdef0u64;
    for i in 0..if shape == "types" { 0 } else { count } {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let offset = match shape {
            "unique" | "modules" => i,
            "reverse" => count - i - 1,
            "random" => state as usize % (count * 2),
            "repeat" | "mixed" => state as usize % (count / 16).max(1),
            "same" => 0,
            _ => panic!("unknown fixture"),
        };
        let module = if shape == "modules" {
            i
        } else {
            i / count.div_ceil(16)
        };
        references[module].push(offset as u32 * 8);
    }
    let mut counts = BTreeMap::<u32, u32>::new();
    for &offset in references.iter().flatten() {
        *counts.entry(offset).or_default() += 1;
    }
    let header = |len: usize| {
        let mut bytes = b"BUSE\x01\0\0\0".to_vec();
        bytes.extend_from_slice(&[7; 16]);
        bytes.extend_from_slice(&(len as u64).to_le_bytes());
        bytes
    };
    let mut expected = [header(types.len()), header(counts.len())];
    for value in &types {
        expected[0].extend_from_slice(&value.to_le_bytes());
    }
    for (&offset, &count) in &counts {
        expected[1].extend_from_slice(&offset.to_le_bytes());
        expected[1].extend_from_slice(&count.to_le_bytes());
    }
    let globals = counts.len();
    drop(counts);
    let output = encode([7; 16], &types, &references);
    assert_eq!(output, expected);
    let bytes = output.iter().map(Vec::len).sum::<usize>();
    let fingerprint = output
        .iter()
        .flatten()
        .fold(0u64, |h, &b| h.wrapping_mul(31).wrapping_add(u64::from(b)));
    drop(output);
    drop(expected);
    for _ in 0..3 {
        black_box(encode([7; 16], &types, &references));
    }
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(encode(
            black_box([7; 16]),
            black_box(&types),
            black_box(&references),
        ));
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"bytes\":{bytes},\"globals\":{globals},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}
