//! Public immutable directory construction, authenticated reads and sparse edits.
use bald_env::CacheMode;
use bald_input_cache_state::{CacheHandles, open_for_output};
use bald_input_storage::LinkStorage;
use bald_relink_reuse::Session;
use bald_relink_state_map::{Tree, initial, initial_local};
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
        "state-map-bench",
    )
    .unwrap()
}
fn key(index: usize) -> u128 {
    (index as u128) << 65
}
fn identity(value: &[u8]) -> u64 {
    value
        .iter()
        .fold(0u64, |h, b| h.wrapping_mul(31).wrapping_add(u64::from(*b)))
}
fn read(tree: &Tree<'_>, queries: &[u128; 4]) -> u64 {
    queries.iter().fold(0u64, |h, q| {
        let value = tree.get(black_box(*q)).unwrap();
        h.wrapping_mul(31)
            .wrapping_add(value.map_or(0, |v| identity(&v).wrapping_add(1)))
    })
}
pub fn run() {
    let args: Vec<_> = std::env::args().filter(|s| s != "--bench").collect();
    let case = &args[1];
    let parts: Vec<_> = case.split('-').collect();
    let count: usize = parts[0].parse().unwrap();
    let width: usize = parts[2].parse().unwrap();
    let iterations: usize = args[2].parse().unwrap();
    let items: Vec<_> = (0..count)
        .map(|i| (key(i), vec![1 + (i % 251) as u8; width]))
        .collect();
    let build = if parts[1] == "local" {
        initial_local
    } else {
        initial
    };
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path().join("cache");
    let cache = session(&path);
    let root = build(&cache, items.clone()).unwrap();
    // Read actual prior-generation payloads, not the just-written map.
    cache.save();
    let cache = session(&path);
    assert_eq!(cache.warm, count != 0);
    let tree = Tree::new(&cache, root).unwrap();
    let queries = [
        key(0),
        key(count / 2),
        key(count.saturating_sub(1)),
        key(count + 1),
    ];
    let target = if parts[3] == "insert" {
        key(count + 1)
    } else {
        key(count / 2)
    };
    let changed = vec![0xfe; width + 1];
    let value = match parts[3] {
        "delete" => None,
        "noop" => items.get(count / 2).map(|(_, v)| v.as_slice()),
        _ => Some(changed.as_slice()),
    };
    let expected: BTreeMap<_, _> = items.iter().cloned().collect();
    let wanted = queries.iter().fold(0u64, |h, q| {
        h.wrapping_mul(31)
            .wrapping_add(expected.get(q).map_or(0, |v| identity(v).wrapping_add(1)))
    });
    assert_eq!(read(&tree, &queries), wanted);
    let mut updated = expected.clone();
    if matches!(parts[3], "edit" | "insert" | "delete" | "noop") {
        if let Some(value) = value {
            updated.insert(target, value.to_vec());
        } else {
            updated.remove(&target);
        }
    }
    let mut warm = Tree::new(&cache, root).unwrap();
    // Include traversal through an existing sparse overlay in warm-read controls.
    if parts[3] == "warm" {
        warm.set(key(count + 1), Some(&changed)).unwrap();
    }
    let warm_reference = if parts[3] == "warm" {
        let mut expected = expected.clone();
        expected.insert(key(count + 1), changed.clone());
        queries.iter().fold(0u64, |h, q| {
            h.wrapping_mul(31)
                .wrapping_add(expected.get(q).map_or(0, |v| identity(v).wrapping_add(1)))
        })
    } else {
        wanted
    };
    assert_eq!(read(&warm, &queries), warm_reference);
    let operation = || -> u128 {
        match parts[3] {
            "build" => {
                u128::from_le_bytes(build(black_box(&cache), black_box(items.clone())).unwrap())
            }
            "read" => u128::from(read(
                &Tree::new(black_box(&cache), black_box(root)).unwrap(),
                &queries,
            )),
            "warm" => u128::from(read(black_box(&warm), &queries)),
            _ => {
                let mut current = Tree::new(black_box(&cache), black_box(root)).unwrap();
                current.set(black_box(target), black_box(value)).unwrap();
                u128::from_le_bytes(current.root())
            }
        }
    };
    let fingerprint = operation();
    // Validate full ordered values and frontier queries before timing edits.
    if matches!(parts[3], "edit" | "insert" | "delete" | "noop" | "build") {
        let result = Tree::new(&cache, fingerprint.to_le_bytes()).unwrap();
        let actual: Vec<_> = result
            .range(0, u128::MAX)
            .unwrap()
            .into_iter()
            .map(|(k, v)| (k, v.to_vec()))
            .collect();
        assert_eq!(
            actual,
            updated
                .iter()
                .map(|(&k, v)| (k, v.clone()))
                .collect::<Vec<_>>()
        );
        assert_eq!(
            result
                .first_at_or_after(target)
                .unwrap()
                .map(|(k, v)| (k, v.to_vec())),
            updated.range(target..).next().map(|(&k, v)| (k, v.clone()))
        );
    } else {
        assert_eq!(
            fingerprint,
            u128::from(if parts[3] == "warm" {
                warm_reference
            } else {
                wanted
            })
        );
    }
    let begin = Instant::now();
    for _ in 0..iterations {
        black_box(operation());
    }
    let ns = begin.elapsed().as_nanos();
    assert_eq!(operation(), fingerprint);
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{ns},\"fingerprint\":{fingerprint},\"length\":{count}}}"
    );
}
