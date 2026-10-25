//! Complete producer/feature metadata append; fixture construction is untimed.
use bald_wasm_metadata::metadata::append;
mod metadata_fixture;
use bald_wasm_options::Options;
use metadata_fixture::fixture;
use std::{collections::BTreeMap, hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let count: usize = args.get(1).map(|a| a.parse().unwrap()).unwrap_or(4096);
    let width: usize = args.get(2).map(|a| a.parse().unwrap()).unwrap_or(3);
    let shape = args.get(3).map(String::as_str).unwrap_or("shared");
    let iterations: usize = args.get(4).map(|a| a.parse().unwrap()).unwrap_or(20);
    let (objects, active) = fixture(count, width, shape);
    let mut opts = Options {
        strip_all: matches!(shape, "strip" | "keep"),
        ..Options::default()
    };
    if shape == "keep" {
        opts.keep_sections.insert("producers".into());
    }
    let features: BTreeMap<_, _> = if shape == "empty" {
        BTreeMap::new()
    } else {
        [("mutable-globals".into(), b'+'), ("sign-ext".into(), b'+')].into()
    };
    let mut check = b"\0asm\x01\0\0\0".to_vec();
    append(&mut check, &objects, &active, features.clone(), &opts);
    if let Some(path) = args.get(5) {
        std::fs::write(path, &check).unwrap();
    }
    let fingerprint = check
        .iter()
        .fold(0u64, |h, &b| h.wrapping_mul(31).wrapping_add(u64::from(b)));
    let mut ns = 0;
    for _ in 0..iterations {
        let owned_features = features.clone();
        let start = Instant::now();
        let mut output = b"\0asm\x01\0\0\0".to_vec();
        append(
            black_box(&mut output),
            black_box(&objects),
            black_box(&active),
            owned_features,
            black_box(&opts),
        );
        black_box(output);
        ns += start.elapsed().as_nanos();
    }
    println!(
        "{{\"ns\":{ns},\"bytes\":{},\"fingerprint\":{fingerprint}}}",
        check.len()
    );
}
