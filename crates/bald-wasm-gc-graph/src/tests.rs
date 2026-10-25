mod reference;

use super::compute;
use bald_input_cache_state::{CacheHandles, open_for_output};
use bald_input_storage::LinkStorage;
use bald_relink_reuse::Session;
use bald_wasm_definitions::definitions::Definitions;
use bald_wasm_gc_reuse::{Seeds, State};
use bald_wasm_object::object::{Chunk, Object, Symbol};
use bald_wasm_values::reachable::Reachable;
use std::{collections::BTreeSet, hint::black_box, time::Instant};

fn objects(count: usize, symbols: usize) -> Vec<Object<'static>> {
    (0..count)
        .map(|o| {
            let mut object = Object {
                name: format!("object{o}.o"),
                ..Object::default()
            };
            for i in 0..symbols {
                object.symbols.push(Symbol {
                    kind: 1,
                    // Absolute symbols need no chunks. Include undefined and local
                    // NO_STRIP symbols to exercise the early exits and file roots.
                    flags: if i % 7 == 3 {
                        0x10
                    } else if i % 7 == 6 {
                        0x282
                    } else {
                        0x200
                    },
                    index: 0,
                    offset: 0,
                    size: 0,
                    alignment: 0,
                    name: "symbol",
                });
            }
            if symbols > 1 {
                object.constructors.push((0, 1));
            }
            object
        })
        .collect()
}

fn run(objects: &[Object<'_>], pending: &[usize], dense: bool, old: bool) -> State {
    let storage = LinkStorage::new();
    let directory = tempfile::tempdir().unwrap();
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
    let session = Session::open_proven(
        CacheHandles::new(Some(&cache)).recorder().read(),
        "gc-bench",
    )
    .unwrap();
    let empty = Reachable::new(objects.iter().map(|_| 0), dense);
    let set = BTreeSet::new();
    let roots: Vec<_> = objects
        .iter()
        .enumerate()
        .filter(|(o, object)| o % 2 == 0 && !object.symbols.is_empty())
        .map(|(o, _)| (o, 0))
        .collect();
    let seeds = Seeds {
        code: &empty,
        data: &empty,
        globals: &set,
        tags: &set,
    };
    let defs = Definitions::new();
    if old {
        reference::compute(objects, &defs, &roots, pending, seeds, dense, &session)
    } else {
        compute(objects, &defs, &roots, pending, seeds, dense, &session)
    }
    .unwrap()
}

fn fingerprint(state: &State) -> u64 {
    let mut h = 0u64;
    for (kind, values) in [
        state.symbols.iter().collect::<Vec<_>>(),
        state.code.iter().collect(),
        state.data.iter().collect(),
        state.globals.iter().copied().collect(),
        state.tags.iter().copied().collect(),
    ]
    .into_iter()
    .enumerate()
    {
        h = h.wrapping_mul(31).wrapping_add(kind as u64);
        for (o, i) in values {
            h = h
                .wrapping_mul(31)
                .wrapping_add(o as u64)
                .wrapping_mul(31)
                .wrapping_add(i as u64);
        }
    }
    for &live in &state.promoted {
        h = h.wrapping_mul(31).wrapping_add(u64::from(live));
    }
    h
}

#[test]
fn pending_membership_preserves_dense_and_ordered_gc() {
    for count in [0, 1, 8, 32] {
        for symbols in [0, 1, 16] {
            let objects = objects(count, symbols);
            for pending in [
                vec![],
                (0..count).collect(),
                (0..count).rev().step_by(2).collect(),
                (0..count).flat_map(|o| [o, o]).collect(),
            ] {
                for dense in [false, true] {
                    let new = run(&objects, &pending, dense, false);
                    let old = run(&objects, &pending, dense, true);
                    assert_eq!(fingerprint(&new), fingerprint(&old));
                    assert_eq!(
                        new.symbols.iter().collect::<Vec<_>>(),
                        old.symbols.iter().collect::<Vec<_>>()
                    );
                    assert_eq!(new.promoted, old.promoted);
                }
            }
        }
    }
}

#[test]
fn pending_flags_preserve_chunk_and_file_roots() {
    let mut objects = objects(16, 16);
    for object in &mut objects {
        object.data.push(Chunk::new(b"data", 0));
        object.data[0].retain = true;
        object.code.push(Chunk::new(&[0, 0x0b], 0));
        object.defined_globals.push(Chunk::new(&[0x41, 0, 0x0b], 0));
        object.global_refs.push(Vec::new());
        object.tags.push(0);
        object.discarded_tags.push(false);
        for (i, kind) in [(0, 1), (1, 0), (2, 2), (4, 4)] {
            object.symbols[i].flags = 0;
            object.symbols[i].kind = kind;
        }
        object.constructors.extend([(0, 2), (0, 4)]);
    }
    for dense in [false, true] {
        for pending in [
            vec![],
            (0..16).rev().collect(),
            (0..16).step_by(2).collect(),
        ] {
            let new = run(&objects, &pending, dense, false);
            let old = run(&objects, &pending, dense, true);
            assert_eq!(new.promoted, old.promoted);
            assert_eq!(
                new.symbols.iter().collect::<Vec<_>>(),
                old.symbols.iter().collect::<Vec<_>>()
            );
            assert_eq!(
                new.code.iter().collect::<Vec<_>>(),
                old.code.iter().collect::<Vec<_>>()
            );
            assert_eq!(
                new.data.iter().collect::<Vec<_>>(),
                old.data.iter().collect::<Vec<_>>()
            );
            assert_eq!(new.globals, old.globals);
            assert_eq!(new.tags, old.tags);
        }
    }
}

#[test]
#[ignore = "component performance measurement"]
fn benchmark_pending_graph() {
    for (count, symbols, iterations) in [(1, 16, 20), (32, 32, 5), (256, 32, 2), (1024, 64, 1)] {
        let objects = objects(count, symbols);
        for shape in ["none", "all", "half", "reverse"] {
            let pending: Vec<_> = match shape {
                "none" => vec![],
                "half" => (0..count).step_by(2).collect(),
                "reverse" => (0..count).rev().collect(),
                _ => (0..count).collect(),
            };
            // Cache/session setup is outside timing; solve includes graph
            // persistence serialization just as the production caller does.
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
            let session = Session::open_proven(
                CacheHandles::new(Some(&cache)).recorder().read(),
                "gc-bench",
            )
            .unwrap();
            let empty = Reachable::new(objects.iter().map(|_| 0), true);
            let set = BTreeSet::new();
            let roots: Vec<_> = (0..count).step_by(2).map(|o| (o, 0)).collect();
            let defs = Definitions::new();
            let mut elapsed = 0;
            let mut identity = None;
            for _ in 0..iterations {
                let seeds = Seeds {
                    code: &empty,
                    data: &empty,
                    globals: &set,
                    tags: &set,
                };
                let start = Instant::now();
                let state = compute(
                    black_box(&objects),
                    &defs,
                    black_box(&roots),
                    black_box(&pending),
                    seeds,
                    true,
                    &session,
                )
                .unwrap();
                elapsed += start.elapsed().as_nanos();
                let hash = fingerprint(&state);
                assert!(identity.is_none_or(|old| old == hash));
                identity = Some(hash);
                black_box(state);
            }
            let fingerprint = identity.unwrap();
            println!(
                "BENCH {{\"case\":\"{count}-{symbols}-{shape}\",\"iterations\":{iterations},\"ns\":{elapsed},\"fingerprint\":{fingerprint}}}"
            );
        }
    }
}
