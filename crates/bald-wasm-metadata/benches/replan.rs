//! Complete metadata append with real retained-plan hits, misses and no cache.
mod metadata_fixture;
use bald_env::CacheMode;
use bald_input_cache_state::{CacheHandles, open_for_output};
use bald_input_storage::LinkStorage;
use bald_relink_reuse::Session;
use bald_wasm_metadata::metadata::append;
use bald_wasm_options::Options;
use std::{collections::BTreeMap, hint::black_box, path::Path, sync::Arc, time::Instant};

fn session(path: &Path) -> Arc<Session> {
    let storage = LinkStorage::new();
    let cache = open_for_output(
        &storage,
        &CacheMode::Path(path.to_owned()),
        &path.with_extension("out"),
        1,
        1,
        0,
        true,
    )
    .unwrap();
    Session::open_proven(
        CacheHandles::new(Some(&cache)).commit().read(),
        "metadata-bench",
    )
    .unwrap()
}
fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = &args[1];
    let fields: Vec<_> = case.split(':').collect();
    let count = fields[0].parse().unwrap();
    let width = fields[1].parse().unwrap();
    let shape = fields[2];
    let mode = fields[3];
    let iterations: usize = args[2].parse().unwrap();
    let (objects, active) = metadata_fixture::fixture(count, width, shape);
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
    let mut expected = b"\0asm\x01\0\0\0".to_vec();
    append(&mut expected, &objects, &active, features.clone(), &opts);
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path().join("cache");
    if mode != "none" {
        let cold = session(&path);
        opts.replan = Some(cold.clone());
        let mut check = b"\0asm\x01\0\0\0".to_vec();
        append(&mut check, &objects, &active, features.clone(), &opts);
        assert_eq!(check, expected);
        if mode == "hit" {
            cold.save();
            let warm = session(&path);
            // Empty metadata is deliberately not retained by the store.
            assert_eq!(warm.warm, expected.len() > 8);
            opts.replan = Some(warm);
        }
    }
    let mut ns = 0;
    for _ in 0..iterations {
        let features = features.clone();
        let start = Instant::now();
        let mut output = b"\0asm\x01\0\0\0".to_vec();
        append(
            black_box(&mut output),
            black_box(&objects),
            black_box(&active),
            features,
            black_box(&opts),
        );
        black_box(output);
        ns += start.elapsed().as_nanos();
    }
    let mut check = b"\0asm\x01\0\0\0".to_vec();
    append(&mut check, &objects, &active, features, &opts);
    assert_eq!(check, expected);
    let fingerprint = check
        .iter()
        .fold(0u64, |h, &b| h.wrapping_mul(31).wrapping_add(b.into()));
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"bytes\":{},\"fingerprint\":{fingerprint},\"ns\":{ns}}}",
        check.len()
    );
}
