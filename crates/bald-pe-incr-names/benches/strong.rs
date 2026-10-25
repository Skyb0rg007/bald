//! Mark sorted namespace subsets; construction and byte fingerprinting are untimed.
use bald_pe_incr_model::Resolved;
use bald_pe_incr_names::{Entry, Names};
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = &args[1];
    let (shape, count) = case.split_once('-').unwrap();
    let count: usize = count.parse().unwrap();
    let iterations: usize = args[2].parse().unwrap();
    let mut names = Names::record((0..count).map(|i| Entry {
        key: i as u128 * 2 + 2,
        resolved: Resolved::Defined {
            rva: i as u64,
            out: 7,
        },
        owner: Some((i % 17) as u32),
    }));
    let positions: Vec<usize> = match shape {
        "empty" => vec![],
        "first" => vec![0],
        "last" => vec![count.saturating_sub(1)],
        "sparse" => {
            let n = count.min(64);
            (0..n)
                .map(|i| i * count.saturating_sub(1) / n.saturating_sub(1).max(1))
                .collect()
        }
        "strided" => (0..count).step_by(3).collect(),
        "half" => (0..count / 2).collect(),
        "missing" => vec![0, count],
        "unsorted" => vec![count.saturating_sub(1), 0],
        _ => (0..count).collect(),
    };
    let keys: Vec<_> = positions.iter().map(|&i| i as u128 * 2 + 2).collect();
    let valid = names.mark_strong(keys.iter().copied());
    let expected = shape != "missing" && shape != "unsorted" && (count != 0 || keys.is_empty());
    assert_eq!(valid, expected);
    let mut bytes = Vec::new();
    names.encode(&mut bytes);
    let fingerprint = bytes
        .iter()
        .fold(0u64, |h, &b| h.wrapping_mul(31).wrapping_add(u64::from(b)));
    drop(bytes);
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(names.mark_strong(black_box(&keys).iter().copied()));
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"keys\":{},\"valid\":{valid},\"fingerprint\":{fingerprint},\"ns\":{}}}",
        keys.len(),
        start.elapsed().as_nanos()
    );
}
