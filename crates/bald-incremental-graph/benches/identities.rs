//! Node identity batches and cold reachability, with fixture setup untimed.
use bald_incremental_graph::{Id, identity, section_identities, solve};
use std::{hint::black_box, time::Instant};

fn sections(objects: &[(Vec<u8>, usize)]) -> (Vec<Id>, Vec<usize>) {
    section_identities(
        objects
            .iter()
            .map(|(origin, count)| (origin.as_slice(), *count)),
    )
}

fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let mode = args.get(1).map(String::as_str).unwrap_or("sections");
    let count: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(65536);
    let length: usize = args.get(3).map(|s| s.parse().unwrap()).unwrap_or(48);
    let iterations: usize = args.get(4).map(|s| s.parse().unwrap()).unwrap_or(10);
    let objects: Vec<_> = (0..count.div_ceil(64))
        .map(|i| {
            let stem = format!("{i:016x}/directory/object_name.o");
            let origin = stem.bytes().cycle().take(length).collect();
            (origin, (count - i * 64).min(64))
        })
        .collect();
    let (precomputed, _) = sections(&objects);
    let edges: Vec<_> = (0..count)
        .map(|i| {
            let mut row = Vec::new();
            if i % 32 != 31 && i + 1 < count {
                row.push(i + 1);
            }
            if i % 4 == 3 {
                row.push(i - 3);
            }
            row
        })
        .collect();
    let roots: Vec<_> = (0..count).map(|i| i % 64 == 0).collect();
    let run = || {
        let objects = black_box(&objects);
        let (ids, starts) = match mode {
            "flat" => (
                objects
                    .iter()
                    .flat_map(|(origin, n)| {
                        (0..*n).map(|i| identity(black_box(origin), black_box(i)))
                    })
                    .collect(),
                Vec::new(),
            ),
            "sections" | "solve" => sections(objects),
            "solve-only" => (Vec::new(), Vec::new()),
            _ => panic!("unknown mode"),
        };
        let (live, reused) = if mode.starts_with("solve") {
            let input = if mode == "solve-only" {
                &precomputed
            } else {
                &ids
            };
            let result = solve(
                None,
                "identity-benchmark",
                black_box(input),
                black_box(&edges),
                black_box(&roots),
            );
            assert_eq!(result.reused, 0);
            (result.live, result.reused)
        } else {
            (Vec::new(), 0)
        };
        (ids, starts, live, reused)
    };
    let output = run();
    if mode.starts_with("solve") {
        assert_eq!(
            output.2,
            (0..count).map(|i| i % 64 < 32).collect::<Vec<_>>()
        );
    }
    let bytes = serde_json::to_vec(&output).unwrap();
    if let Some(path) = args.get(5) {
        std::fs::write(path, &bytes).unwrap();
    }
    let fingerprint = bytes.iter().fold(0u64, |h, &b| {
        h.wrapping_mul(0x100000001b3).wrapping_add(u64::from(b))
    });
    drop(output);
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(run());
    }
    println!(
        "{{\"ns\":{},\"nodes\":{count},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}
