//! Complete segment ordering; fixtures and reference grouping are untimed.
use bald_wasm_data_order::data_order::{by_output_segment, rank};
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args
        .get(1)
        .map(String::as_str)
        .unwrap_or("65536-16384-interleaved");
    let parts: Vec<_> = case.split('-').collect();
    let count: usize = parts[0].parse().unwrap();
    let keys: usize = parts[1].parse().unwrap();
    let shape = parts[2];
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(10);
    let prefixes = [".rodata.", ".data.", "other.", ".tdata.", ".bss."];
    let names: Vec<_> = (0..keys)
        .map(|i| {
            let category = if shape == "ranked" {
                (i * 5 / keys).min(4)
            } else {
                i * 3 % 5
            };
            format!("{}{:08x}", prefixes[category], i)
        })
        .collect();
    let ids: Vec<_> = (0..count)
        .map(|i| {
            if shape == "interleaved" {
                i % keys
            } else {
                i * keys / count
            }
        })
        .collect();
    let input: Vec<_> = (0..count).map(|i| (i / 1024, i % 1024)).collect();
    let key = |r: (usize, usize)| {
        let id = ids[r.0 * 1024 + r.1];
        (names[id].as_str(), id.is_multiple_of(7))
    };
    let mut groups = vec![Vec::new(); keys];
    let mut encountered = Vec::new();
    for (i, &r) in input.iter().enumerate() {
        let id = ids[i];
        if groups[id].is_empty() {
            encountered.push(id);
        }
        groups[id].push(r);
    }
    encountered.sort_by_key(|&id| rank(&names[id]));
    let mut expected_data = Vec::new();
    let mut expected_starts = Vec::new();
    for id in encountered {
        expected_starts.push(expected_data.len());
        expected_data.extend_from_slice(&groups[id]);
    }
    expected_starts.push(expected_data.len());
    let run = || {
        let mut data = input.clone();
        let starts = by_output_segment(&mut data, key);
        (data, starts)
    };
    let output = run();
    assert_eq!(output, (expected_data, expected_starts));
    let fingerprint = output
        .0
        .iter()
        .flat_map(|&(a, b)| [a, b])
        .chain(output.1.iter().copied())
        .fold(0u64, |h, i| h.wrapping_mul(31).wrapping_add(i as u64));
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(run());
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"chunks\":{count},\"keys\":{keys},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}
