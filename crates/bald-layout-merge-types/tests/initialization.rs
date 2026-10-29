use bald_input_storage::LinkStorage;
use bald_layout_merge_types::{FragMap, LazyFrags, MergeFrag, OutputSectionId};
use bald_parallel_write::SeededOnce;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicUsize, Ordering};

#[test]
fn poisoned_radix_storage_never_exposes_seed_as_a_value() {
    let slot = SeededOnce::new(0x1234u64);
    let calls = AtomicUsize::new(0);
    assert!(
        catch_unwind(AssertUnwindSafe(|| slot.get_or_init(|seed| {
            assert_eq!(seed, 0x1234);
            panic!("radix construction failed before publication")
        })))
        .is_err()
    );
    for _ in 0..3 {
        assert_eq!(slot.get(), None);
        assert!(
            catch_unwind(AssertUnwindSafe(|| slot.get_or_init(|_| {
                calls.fetch_add(1, Ordering::Relaxed);
                99
            })))
            .is_err()
        );
    }
    assert_eq!(calls.load(Ordering::Relaxed), 0);
    assert_eq!(SeededOnce::new(0x1234u64).get_or_init(|s| s + 1), 0x1235);
}

#[test]
fn failed_fragments_remain_failed_through_both_lookup_routes_and_threads() {
    for compact in [false, true] {
        let storage = LinkStorage::new();
        // SAFETY: the initializer never returns an invalid fragment table.
        let lazy = unsafe { LazyFrags::new(1, None, || panic!("fragment construction failed")) };
        // SAFETY: the closure captures no data accessed during destruction.
        let lazy = unsafe { storage.retain_borrowed(lazy) };
        let map = FragMap::lazy(&storage, OutputSectionId::from_u32(0), lazy, compact, true);
        std::thread::scope(|scope| {
            for _ in 0..4 {
                let map = &map;
                let lazy = &lazy;
                scope.spawn(move || {
                    for _ in 0..3 {
                        assert!(catch_unwind(AssertUnwindSafe(|| lazy.get())).is_err());
                        assert!(catch_unwind(AssertUnwindSafe(|| map.map_offset(0))).is_err());
                        assert!(
                            catch_unwind(AssertUnwindSafe(|| map.prepare_offset_map())).is_err()
                        );
                    }
                });
            }
        });
    }
}

#[test]
fn concurrent_lazy_publication_matches_eager_maps_and_duplicates() {
    for compact in [false, true] {
        let storage = LinkStorage::new();
        let fragments: Vec<_> = (0..70_000u32)
            .map(|i| MergeFrag {
                discarded: false,
                in_off: i,
                out_off: i * 3,
                len: 1,
                owned: true,
                shard: 0,
            })
            .collect();
        let calls = AtomicUsize::new(0);
        // SAFETY: nonempty sorted table; no prebuilt radix is supplied.
        let lazy = unsafe {
            LazyFrags::new(fragments.len(), Some(fragments[0]), || {
                calls.fetch_add(1, Ordering::Relaxed);
                (&fragments, None)
            })
        };
        // SAFETY: the closure captures no data accessed during destruction.
        let lazy = unsafe { storage.retain_borrowed(lazy) };
        let map = FragMap::lazy(&storage, OutputSectionId::from_u32(0), lazy, compact, true);
        let duplicate = map.duplicate(&storage);
        assert_eq!(map.fragment_count(), fragments.len());
        assert_eq!(map.first_fragment().unwrap().out_off, 0);
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        let eager = FragMap::new(&storage, OutputSectionId::from_u32(0), &fragments, compact);
        std::thread::scope(|scope| {
            for map in [&map, &duplicate, &map, &duplicate] {
                let eager = &eager;
                scope.spawn(move || {
                    let prepared = map.prepare_offset_map();
                    for offset in (0..70_003)
                        .step_by(31)
                        .chain([69_999, 70_000, 70_001, u64::MAX])
                    {
                        let expected = eager.map_offset(offset).ok();
                        assert_eq!(map.map_offset(offset).ok(), expected);
                        // SAFETY: prepared belongs to this immutable map.
                        assert_eq!(
                            unsafe { map.map_offset_prepared(prepared, offset) }.ok(),
                            expected
                        );
                    }
                });
            }
        });
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }
}

#[test]
fn eager_empty_tables_are_rejected_before_any_lookup() {
    for compact in [false, true] {
        let storage = LinkStorage::new();
        assert!(
            catch_unwind(AssertUnwindSafe(|| FragMap::new(
                &storage,
                OutputSectionId::from_u32(0),
                &[],
                compact,
            )))
            .is_err()
        );
    }
}
