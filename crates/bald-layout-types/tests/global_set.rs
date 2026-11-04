use bald_input_types::GlobalId;
use bald_layout_types::GlobalSet;
use std::sync::Arc;

#[test]
fn membership_and_iteration_match_a_sorted_set_across_representation_boundary() {
    for (members, globals) in [
        (0, 0),
        (1, 8),
        (255, 512),
        (256, 512),
        (257, 512),
        (512, 512),
        (256, 65536),
        (4095, 65536),
        (4096, 4096),
        (4096, 65536),
        (4097, 65536),
        (4098, 65536),
        (4099, 65536),
        (4100, 65536),
        (4101, 65536),
        (4102, 65536),
        (4103, 65536),
        (32768, 65536),
    ] {
        let indices: Vec<_> = (0..members).map(|i| GlobalId::from_usize_unchecked((i * 7919) % globals)).collect();
        let mut expected: Vec<_> = indices.iter().map(|id| id.index()).collect();
        expected.sort_unstable();
        expected.dedup();
        let set = GlobalSet::from_slice(&indices, globals);
        assert_eq!(matches!(&set, GlobalSet::Dense(_)), members >= 4096);
        let mut actual: Vec<_> = set.iter().map(|id| id.index()).collect();
        actual.sort_unstable();
        assert_eq!(actual, expected);
        for i in 0..globals {
            assert_eq!(set.contains(&GlobalId::from_usize_unchecked(i)), expected.binary_search(&i).is_ok());
        }
        let cloned = set.clone();
        if let (GlobalSet::Dense(first), GlobalSet::Dense(second)) = (&set, &cloned) {
            assert!(Arc::ptr_eq(first, second));
        }
        drop(set);
        let mut actual: Vec<_> = cloned.iter().map(|id| id.index()).collect();
        actual.sort_unstable();
        assert_eq!(actual, expected);
        let consumed = GlobalSet::from_indices(indices, globals);
        let mut actual: Vec<_> = consumed.iter().map(|id| id.index()).collect();
        actual.sort_unstable();
        assert_eq!(actual, expected);
    }
}

#[test]
fn duplicates_and_last_index_leave_other_flags_clear() {
    let last = GlobalId::from_u32(65535);
    let indices = vec![last; 4096];
    let set = GlobalSet::from_slice(&indices, 65536);
    let GlobalSet::Dense(flags) = &set else {
        panic!("dense boundary");
    };
    assert_eq!(flags.len(), 65536);
    assert_eq!(flags[65535], 1);
    assert!(flags[..65535].iter().all(|&flag| flag == 0));
    assert_eq!(set.iter().collect::<Vec<_>>(), vec![last]);
    let tiny = GlobalSet::from_slice(&vec![GlobalId::from_u32(0); 4096], 1);
    assert!(tiny.contains(&GlobalId::from_u32(0)));
}

#[test]
#[should_panic]
fn dense_construction_still_rejects_out_of_bounds_indices() {
    GlobalSet::from_slice(&vec![GlobalId::from_u32(1); 4096], 1);
}

#[test]
fn bounded_sets_preserve_membership_across_density_and_size_boundaries() {
    for count in [63, 64, 65] {
        for globals in [count * 2, count * 2 + 2, count * 16] {
            for repeated in [false, true] {
                let indices: Vec<_> = (0..count)
                    .rev()
                    .map(|index| GlobalId::from_usize_unchecked(if repeated { 7 } else { index * 2 }))
                    .collect();
                let sparse = GlobalSet::from_slice(&indices, globals);
                let bounded = GlobalSet::from_bounded_slice(&indices, globals);
                let consumed = GlobalSet::from_indices(indices, globals);
                assert_eq!(matches!(&bounded, GlobalSet::Dense(_)), count >= 64 && count >= globals / 2);
                for index in 0..globals {
                    let global = GlobalId::from_usize_unchecked(index);
                    assert_eq!(bounded.contains(&global), sparse.contains(&global));
                    assert_eq!(consumed.contains(&global), sparse.contains(&global));
                }
                let sorted = |set: &GlobalSet| {
                    let mut ids: Vec<_> = set.iter().collect();
                    ids.sort_unstable_by_key(|id| id.get());
                    ids
                };
                assert_eq!(sorted(&bounded), sorted(&sparse));
                assert_eq!(sorted(&consumed), sorted(&sparse));
            }
        }
    }
}
