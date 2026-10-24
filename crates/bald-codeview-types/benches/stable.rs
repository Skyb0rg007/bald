//! Stable graph validation; fixture creation and fingerprinting are untimed.
use bald_codeview_types::{FIRST, Index, Map, Space, stable_graph_records};
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("mixed");
    let iterations: usize = args.get(2).map(|n| n.parse().unwrap()).unwrap_or(20);
    let shape = case.strip_prefix("shared-").unwrap_or(case);
    let count = match shape {
        "single" => 1,
        "small" => 16,
        _ => 16_384,
    };
    let mut old = 4u32.to_le_bytes().to_vec();
    let mut new = old.clone();
    for i in 0..count {
        let refs = match shape {
            "none" => 0,
            "many" => 32,
            "mixed" => [0, 1, 32, 2][i % 4],
            _ => 1,
        };
        for (stream, primitive) in [(&mut old, 0x74u32), (&mut new, 0x75u32)] {
            stream.extend_from_slice(&((6 + refs * 4) as u16).to_le_bytes());
            stream.extend_from_slice(&0x1201u16.to_le_bytes());
            stream.extend_from_slice(&(refs as u32).to_le_bytes());
            for r in 0..refs {
                let value = if r % 2 == 0 {
                    primitive
                } else {
                    FIRST + i as u32
                };
                stream.extend_from_slice(&value.to_le_bytes());
            }
        }
    }
    let map = Map::embedded(
        (0..count)
            .map(|i| Index {
                space: Space::Type,
                value: FIRST + (count - i - 1) as u32,
            })
            .collect(),
    );
    let new = if case.starts_with("shared-") {
        &old
    } else {
        &new
    };
    let run = || stable_graph_records(black_box(&old), black_box(new), black_box(&map)).unwrap();
    let output = run();
    let fingerprint = output
        .iter()
        .flat_map(|r| r.old.iter().chain(&r.new))
        .fold(0u64, |h, &b| h.wrapping_mul(31).wrapping_add(u64::from(b)));
    drop(output);
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(run());
    }
    println!(
        "{{\"ns\":{},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}
