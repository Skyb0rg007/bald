//! Complete retained refinement; fixtures, pool/session setup and checks untimed.
use bald_icf_partition::{refine_classes, retained};
use bald_input_cache_state::{CacheHandles, open_for_output};
use bald_input_storage::LinkStorage;
use bald_relink_reuse::Session;
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let fields: Vec<_> = args[1].split('-').collect();
    let threads: usize = fields[0].parse().unwrap();
    let count: usize = fields[1].parse().unwrap();
    let shape = fields[2];
    let warm = fields[3] == "warm";
    let iterations: usize = args[2].parse().unwrap();
    let initial: Vec<_> = (0..count)
        .map(|i| match shape {
            "pairs" | "connected" => (i / 2 * 2) as u32,
            "blocks" | "collisions" => (i / 16 * 16) as u32,
            "singletons" => i as u32,
            _ => panic!("unknown shape"),
        })
        .collect();
    let targets: Vec<_> = (0..count)
        .map(|i| {
            if shape == "connected" {
                (i + 1) % count
            } else {
                i
            }
        })
        .collect();
    let hash =
        |i: usize, classes: &[u32]| u64::from(classes[i]).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let equal = |a: usize, b: usize, classes: &[u32]| {
        classes[a] == classes[b]
            && (shape != "collisions" || a % 3 == b % 3)
            && (shape != "connected" || classes[targets[a]] == classes[targets[b]])
    };
    let directory = tempfile::tempdir().unwrap();
    let storage = LinkStorage::new();
    let cache = open_for_output(
        &storage,
        &bald_env::CacheMode::Path(directory.path().join("cache")),
        &directory.path().join("output"),
        1,
        1,
        1,
        true,
    )
    .unwrap();
    let read = CacheHandles::new(Some(&cache)).commit().read();
    let open = || Session::open_proven(read, "retained-bench").unwrap();
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .build()
        .unwrap();
    pool.install(|| {
        let run = |session: &Session| {
            retained::refine(
                initial.clone(),
                |i| std::iter::once(targets[i]),
                hash,
                equal,
                Some(session),
                "bench",
            )
        };
        let expected = refine_classes(
            initial.clone(),
            |i| std::iter::once(targets[i]),
            hash,
            equal,
        );
        if warm {
            let session = open();
            assert_eq!(run(&session), expected);
            session.save_current();
        }
        let fingerprint = expected
            .iter()
            .fold(0u64, |h, &id| h.wrapping_mul(31).wrapping_add(id.into()));
        let mut elapsed = 0;
        for _ in 0..iterations {
            let session = open();
            let start = Instant::now();
            let output = run(black_box(&session));
            elapsed += start.elapsed().as_nanos();
            assert_eq!(output, expected);
            black_box(output);
        }
        println!("{{\"ns\":{elapsed},\"fingerprint\":{fingerprint}}}");
    });
}
