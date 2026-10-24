use bald_merge_fragment_live::FragLive;
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("mixed-4096");
    let iterations: usize = args.get(2).map(|n| n.parse().unwrap()).unwrap_or(100);
    let (shape, count) = case.split_once('-').unwrap();
    let count: usize = count.parse().unwrap();
    let counts: Vec<_> = match shape {
        "none" => (0..count).map(|_| (17, false)).collect(),
        "bits" => (0..count).map(|i| (1, i % 2 == 0)).collect(),
        "short" => (0..count).map(|i| (17, i % 2 == 0)).collect(),
        "mixed" => (0..count)
            .map(|i| ([0, 1, 63, 64, 65, 257, 1024][i % 7], i % 3 != 0))
            .collect(),
        "large" => (0..count).map(|i| (65537, i % 2 == 0)).collect(),
        _ => panic!("unknown shape"),
    };
    let run = || FragLive::new(black_box(&counts).iter().copied());
    let live = run();
    let mut fingerprint = 0u64;
    for (si, &(count, all)) in counts.iter().enumerate() {
        for fi in 0..count {
            let bit = live.get(si, fi);
            assert_eq!(bit, all);
            fingerprint = fingerprint.wrapping_mul(31).wrapping_add(u64::from(bit));
        }
    }
    drop(live);
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(run());
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}
