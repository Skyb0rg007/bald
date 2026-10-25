//! Complete fold-map reuse: build/validation/sorting/encoding/retention timed.
use bald_icf_partition::folds::reuse;
use bald_input_cache_state::{CacheHandles, open_for_output};
use bald_input_storage::LinkStorage;
use bald_relink_reuse::Session;
use rustc_hash::FxHashMap;
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let fields: Vec<_> = args[1].split('-').collect();
    let count: usize = fields[0].parse().unwrap();
    let wide = fields[1] == "wide";
    let warm = fields[2] == "warm";
    let iterations: usize = args[2].parse().unwrap();
    let expected: FxHashMap<_, _> = (0..count)
        .map(|i| {
            if wide {
                (
                    (i.wrapping_mul(1000003), usize::MAX / 2 + i),
                    (i.wrapping_mul(1000003), usize::MAX / 2 - i),
                )
            } else {
                ((i / 4096, i % 4096 * 2), (i / 4096, i % 4096 * 2 + 1))
            }
        })
        .collect();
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
    let open = || Session::open_proven(read, "fold-bench").unwrap();
    let key = [42; 16];
    let run = |session: &Session| {
        reuse(
            Some(session),
            key,
            |object, section| wide || (object < count.div_ceil(4096) && section < 8192),
            |object, section| (object, section),
            |(object, section)| [object, section],
            || {
                assert!(!warm, "warm cache must reuse");
                expected.clone()
            },
        )
    };
    if warm {
        let session = open();
        let output = reuse(
            Some(&session),
            key,
            |_, _| true,
            |a, b| (a, b),
            |(a, b)| [a, b],
            || expected.clone(),
        );
        assert_eq!(output, expected);
        session.save_current();
    }
    let mut rows: Vec<_> = expected
        .iter()
        .map(|(&(a, b), &(c, d))| [a, b, c, d])
        .collect();
    rows.sort_unstable();
    let fingerprint = rows
        .iter()
        .flatten()
        .fold(0u64, |h, &v| h.wrapping_mul(31).wrapping_add(v as u64));
    let mut elapsed = 0;
    let mut size = None;
    for _ in 0..iterations {
        let session = open();
        let start = Instant::now();
        let output = run(black_box(&session));
        elapsed += start.elapsed().as_nanos();
        assert_eq!(output, expected);
        let bytes = session.recorded(key).unwrap();
        assert!(size.is_none_or(|old| old == bytes.len()));
        size = Some(bytes.len());
        black_box(output);
    }
    let snapshot_bytes = size.unwrap();
    println!(
        "{{\"ns\":{elapsed},\"snapshot_bytes\":{snapshot_bytes},\"fingerprint\":{fingerprint}}}"
    );
}
