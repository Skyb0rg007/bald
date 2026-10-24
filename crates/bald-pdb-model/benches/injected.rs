//! Full injected-source construction; fixtures and fingerprints are untimed.
use bald_pdb_model::injected::add;
use rustc_hash::FxHashMap;
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("4096");
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(100);
    let (count, size) = match case {
        "none" => (0, 0),
        "many" => (64, 4096),
        _ => (1, case.parse::<usize>().unwrap()),
    };
    let sources: Vec<_> = (0..count)
        .map(|i| {
            (
                format!("view_{i}.natvis"),
                (0..size)
                    .map(|j| ((j * 73 + j / 256 + i * 11) % 256) as u8)
                    .collect(),
            )
        })
        .collect();
    let names: FxHashMap<_, _> = sources
        .iter()
        .enumerate()
        .map(|(i, (name, _))| (name.as_str(), i as u32))
        .collect();
    let run = || {
        let mut streams = vec![Vec::new(); 7];
        let named = add(black_box(&sources), black_box(&names), &mut streams).unwrap();
        (streams, named)
    };
    let (streams, named) = run();
    let mut fingerprint = streams
        .iter()
        .flatten()
        .fold(0u64, |h, &b| h.wrapping_mul(31).wrapping_add(u64::from(b)));
    for (name, index) in named {
        for byte in name.bytes().chain(index.to_le_bytes()) {
            fingerprint = fingerprint.wrapping_mul(31).wrapping_add(u64::from(byte));
        }
    }
    drop(streams);
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(run());
    }
    println!(
        "{{\"ns\":{},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}
