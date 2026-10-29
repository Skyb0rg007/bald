use bald_input_storage::LinkStorage;
use bald_layout_merge_types::{
    FragMap, LazyFrags, MergeFrag, MergeWrite, MergeWritePlanBuilder, OutputSectionId,
};

static BYTES: [u8; 8] = [0; 8];

#[test]
fn a_panicking_lazy_initializer_never_publishes_an_empty_table_on_retry() {
    // SAFETY: this initializer never returns, so it cannot publish an invalid table.
    let lazy = unsafe { LazyFrags::new(1, None, || panic!("initializer failed")) };
    for _ in 0..2 {
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| lazy.get())).is_err(),
            "a failed initializer must keep failing rather than publish an empty table"
        );
    }
}

#[test]
fn merge_write_coalescing_preserves_input_boundaries_and_gaps() {
    let data = *b"abcdefgh";
    let mut writes = Vec::new();
    // SAFETY: all source ranges in this test are slices of `data`.
    unsafe {
        MergeWrite::new(&data[..1], 0).push_coalesced(&mut writes, 0);
        MergeWrite::new(&data[1..2], 1).push_coalesced(&mut writes, 0);
        assert_eq!(writes.len(), 1);
        assert_eq!(writes[0].bytes(), b"ab");

        // Even adjacent source/output ranges must stay separate when a
        // new input stream starts: addresses alone cannot prove provenance.
        let first_write = writes.len();
        MergeWrite::new(&data[2..3], 2).push_coalesced(&mut writes, first_write);
        MergeWrite::new(&data[3..4], 3).push_coalesced(&mut writes, first_write);
        assert_eq!(writes.len(), 2);
        assert_eq!(writes[1].bytes(), b"cd");

        MergeWrite::new(&data[5..6], 4).push_coalesced(&mut writes, first_write);
        MergeWrite::new(&data[6..7], 6).push_coalesced(&mut writes, first_write);
    }
    assert_eq!(writes.len(), 4);
    assert_eq!(writes[2].bytes(), b"f");
    assert_eq!(writes[2].out_off, 4);
    assert_eq!(writes[3].bytes(), b"g");
    assert_eq!(writes[3].out_off, 6);
}

#[test]
fn merge_write_plan_proves_disjoint_ranges() {
    let section = OutputSectionId::from_u32(0);
    let mut builder = MergeWritePlanBuilder::new(1);
    builder
        .push_rebased(section, vec![MergeWrite::new(&BYTES[..2], 0)], 1, 8)
        .unwrap();
    builder
        .push(section, vec![MergeWrite::new(&BYTES[2..4], 3)], 8)
        .unwrap();
    assert_eq!(builder.finish().groups().len(), 2);
}

#[test]
fn merge_write_coverage_excludes_alignment_holes() {
    for gap in [0, 1, 16] {
        let mut builder = MergeWritePlanBuilder::new(1);
        builder
            .push_rebased(
                OutputSectionId::from_u32(0),
                vec![
                    MergeWrite::new(&BYTES[..2], 0),
                    MergeWrite::new(&BYTES[2..4], 2 + gap),
                ],
                3,
                64,
            )
            .unwrap();
        assert_eq!(
            builder.finish().groups()[0].contiguous_range(),
            (gap == 0).then_some((3, 7))
        );
    }
}

#[test]
fn merge_write_plan_rejects_overlapping_groups() {
    let section = OutputSectionId::from_u32(0);
    let mut builder = MergeWritePlanBuilder::new(1);
    builder
        .push(section, vec![MergeWrite::new(&BYTES[..4], 1)], 8)
        .unwrap();
    let error = builder
        .push(section, vec![MergeWrite::new(&BYTES[4..6], 4)], 8)
        .unwrap_err();
    assert!(error.to_string().contains("overlap"));
}

#[test]
fn merge_write_plan_rejects_section_overflow() {
    let mut builder = MergeWritePlanBuilder::new(1);
    let error = builder
        .push(
            OutputSectionId::from_u32(0),
            vec![MergeWrite::new(&BYTES[..4], 5)],
            8,
        )
        .unwrap_err();
    assert!(error.to_string().contains("exceed"));
}

#[test]
fn parallel_fragment_index_matches_serial() {
    // About 80k buckets of 64 bytes, enough for the parallel ranges, with
    // fragments of varied lengths and some gaps between them.
    let mut frags = Vec::new();
    let mut at = 0u32;
    for i in 0..120_000u32 {
        let len = 1 + (i * 7919) % 61;
        frags.push(MergeFrag {
            discarded: false,
            in_off: at,
            out_off: i.wrapping_mul(5),
            len,
            owned: true,
            shard: 0,
        });
        at += len + if i % 11 == 0 { 9 } else { 0 };
    }
    let end = u64::from(at);
    let lookups = |compact: bool, threads: usize| -> Vec<Option<u64>> {
        let storage = LinkStorage::new();
        let frags = storage.retain(frags.clone()).as_slice();
        rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .unwrap()
            .install(|| {
                let map = FragMap::new(&storage, OutputSectionId::from_u32(0), frags, compact);
                (0..end + 8)
                    .step_by(3)
                    .map(|at| map.map_offset(at).ok())
                    .collect()
            })
    };
    for compact in [false, true] {
        assert!(
            lookups(compact, 1) == lookups(compact, 4),
            "compact {compact}"
        );
    }
}

#[test]
fn compact_fragment_radix_matches_wide_across_blocks() {
    // One-byte fragments are the maximum possible fine-index density.
    // Crossing 65,536 fragments also proves that a compact block's u16
    // delta is combined with, rather than truncating, its u32 base.
    let frags: Vec<MergeFrag> = (0..70_000u32)
        .map(|i| MergeFrag {
            discarded: false,
            in_off: i,
            out_off: i.wrapping_mul(3),
            len: 1,
            owned: true,
            shard: 0,
        })
        .collect();
    let storage = LinkStorage::new();
    let wide_frags = storage.retain(frags.clone()).as_slice();
    let compact_frags = storage.retain(frags).as_slice();
    let wide = FragMap::new(&storage, OutputSectionId::from_u32(0), wide_frags, false);
    let compact = FragMap::new(&storage, OutputSectionId::from_u32(0), compact_frags, true);

    for offset in 0..70_000u64 {
        assert_eq!(
            compact.map_offset(offset).unwrap(),
            wide.map_offset(offset).unwrap(),
            "offset {offset}",
        );
    }
    assert_eq!(compact.map_offset(70_000).unwrap(), 69_999 * 3 + 1);
    assert_eq!(wide.map_offset(70_000).unwrap(), 69_999 * 3 + 1);
    assert!(compact.map_offset(70_001).is_err());
    assert!(wide.map_offset(70_001).is_err());
}

#[test]
fn script_merge_groups_join_and_move_without_overlapping() {
    let section = OutputSectionId::from_u32(0);
    let mut builder = MergeWritePlanBuilder::new(1);
    builder
        .push(section, vec![MergeWrite::new(&BYTES[..4], 0)], 32)
        .unwrap();
    let mut plan = builder.finish();
    let writes = vec![
        MergeWrite::new(&BYTES[..2], 8),
        MergeWrite::new(&BYTES[..2], 12),
    ];
    let group = plan.push_group(section, writes, 32).unwrap();
    plan.move_group(group, 20, 32).unwrap();
    let moved: Vec<u32> = plan.groups()[group]
        .writes()
        .iter()
        .map(|w| w.out_off)
        .collect();
    assert_eq!(moved, [20, 24]);
    // Onto the first group, or past the section's end, is refused.
    assert!(plan.move_group(group, 2, 32).is_err());
    assert!(plan.move_group(group, 30, 32).is_err());
    assert!(
        plan.push_group(section, vec![MergeWrite::new(&BYTES[..4], 22)], 32)
            .is_err()
    );
}

#[test]
fn end_offset_names_the_last_fragment_end_without_accepting_gaps() {
    let storage = LinkStorage::new();
    let fragments = storage.retain(vec![
        MergeFrag {
            discarded: false,
            in_off: 0,
            out_off: 40,
            len: 4,
            owned: true,
            shard: 0,
        },
        MergeFrag {
            discarded: false,
            in_off: 8,
            out_off: 20,
            len: 3,
            owned: true,
            shard: 0,
        },
    ]);
    for compact in [false, true] {
        let map = FragMap::new(&storage, OutputSectionId::from_u32(0), fragments, compact);
        assert!(map.map_offset(4).is_err());
        assert_eq!(map.map_offset(11).unwrap(), 23);
        assert!(map.map_offset(12).is_err());
    }
}

#[test]
fn concurrent_lazy_publication_matches_eager_maps_in_both_representations() {
    for compact in [false, true] {
        let storage = LinkStorage::new();
        let frags: Vec<_> = (0..1024)
            .map(|i| MergeFrag {
                discarded: false,
                in_off: i * 8,
                out_off: (1023 - i) * 8,
                len: 8,
                owned: true,
                shard: 0,
            })
            .collect();
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = calls.clone();
        let frags = storage.retain(frags).as_slice();
        // SAFETY: the nonempty, sorted table contains exactly the declared entries.
        let lazy = unsafe {
            LazyFrags::new(frags.len(), frags.first().copied(), move || {
                counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                (frags, None)
            })
        };
        // SAFETY: the closure only drops references without dereferencing them.
        let lazy = unsafe { storage.retain_borrowed(lazy) };
        let map = FragMap::lazy(&storage, OutputSectionId::from_u32(0), lazy, compact, true);
        let eager = FragMap::new(&storage, OutputSectionId::from_u32(0), frags, compact);
        let barrier = std::sync::Barrier::new(8);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                let (map, eager, barrier) = (&map, &eager, &barrier);
                scope.spawn(move || {
                    barrier.wait();
                    let prepared = map.prepare_offset_map();
                    for offset in (0..8192).rev() {
                        // SAFETY: prepared came from this exact map.
                        assert_eq!(
                            unsafe { map.map_offset_prepared(prepared, offset) }.unwrap(),
                            eager.map_offset(offset).unwrap()
                        );
                    }
                });
            }
        });
        assert_eq!(calls.load(std::sync::atomic::Ordering::Relaxed), 1);
    }
}

#[test]
fn failed_fragment_publication_is_fail_closed_through_prepared_and_ordinary_access() {
    for compact in [false, true] {
        let storage = LinkStorage::new();
        // SAFETY: the initializer cannot return a malformed table.
        let lazy = unsafe { LazyFrags::new(1, None, || panic!("injected failure")) };
        // SAFETY: the closure only drops references without dereferencing them.
        let lazy = unsafe { storage.retain_borrowed(lazy) };
        let map = FragMap::lazy(&storage, OutputSectionId::from_u32(0), lazy, compact, true);
        for prepared in [false, true, false, true] {
            assert!(
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    if prepared {
                        map.prepare_offset_map();
                    } else {
                        let _ = map.map_offset(1);
                    }
                }))
                .is_err()
            );
        }
    }
}

#[test]
fn discarded_fragments_keep_their_input_extent_but_have_no_output_address() {
    let storage = LinkStorage::new();
    let fragments = storage.retain(vec![
        MergeFrag {
            discarded: false,
            in_off: 0,
            out_off: 10,
            len: 4,
            owned: true,
            shard: 0,
        },
        MergeFrag {
            discarded: true,
            in_off: 4,
            out_off: 0,
            len: 4,
            owned: false,
            shard: 0,
        },
        MergeFrag {
            discarded: false,
            in_off: 8,
            out_off: 20,
            len: 4,
            owned: true,
            shard: 0,
        },
    ]);
    for compact in [false, true] {
        let map = FragMap::new(&storage, OutputSectionId::from_u32(0), fragments, compact);
        for offset in 4..8 {
            assert!(map.is_discarded(offset));
            assert!(map.map_offset(offset).is_err());
        }
        for (offset, output) in [(0, 10), (3, 13), (8, 20), (11, 23), (12, 24)] {
            assert!(!map.is_discarded(offset));
            assert_eq!(map.map_offset(offset).unwrap(), output);
        }
    }
}
