use bald_input_types::GlobalId;
use bald_layout_dyn_strings::versions::build_definitions;
use rustc_hash::FxHashMap;
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let symbols: usize = args.get(1).map(|s| s.parse().unwrap()).unwrap_or(65536);
    let versions: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(1024);
    let iterations: usize = args.get(3).map(|s| s.parse().unwrap()).unwrap_or(10);
    let explicit: FxHashMap<_, _> = (0..symbols)
        .map(|i| {
            (
                GlobalId::from_usize_unchecked(i),
                (
                    format!("VERSION_{:05}", i % versions).into_bytes(),
                    i % 2 == 0,
                ),
            )
        })
        .collect();
    let run = || {
        let mut dynstr = vec![0];
        let definitions = build_definitions(
            &mut dynstr,
            None,
            "libtest.so",
            Vec::new(),
            black_box(&explicit),
            true,
        )
        .unwrap();
        (dynstr, definitions)
    };
    let (bytes, definitions) = run();
    assert_eq!(definitions.records.len(), versions.min(symbols) + 1);
    let fingerprint = bytes
        .iter()
        .fold(0u64, |h, &b| h.wrapping_mul(31).wrapping_add(u64::from(b)));
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(run());
    }
    println!(
        "{{\"ns\":{},\"fingerprint\":{fingerprint},\"size\":{}}}",
        start.elapsed().as_nanos(),
        bytes.len()
    );
}
