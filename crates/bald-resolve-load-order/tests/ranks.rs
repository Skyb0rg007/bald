use bald_resolve_load_order::ranks;

#[test]
fn recursive_members_follow_the_eager_input_at_their_frontier() {
    let frontiers = [0, 3, 3, 3, 4];
    assert_eq!(
        ranks(&[true; 5], &[2, 1], None, Some(&frontiers)).unwrap(),
        [1, 4, 3, 2, 5]
    );
    assert_eq!(
        ranks(
            &[true, false, true, true, true],
            &[2, 1],
            None,
            Some(&frontiers)
        )
        .unwrap(),
        [1, 0, 3, 2, 4]
    );
}

#[test]
fn nonmonotone_or_repeated_extractions_keep_the_general_order() {
    assert_eq!(
        ranks(&[true; 5], &[1, 2], None, Some(&[0, 4, 2, 3, 4])).unwrap(),
        [1, 5, 2, 3, 4]
    );
    assert_eq!(
        ranks(&[true; 3], &[1, 1], None, Some(&[0, 1, 2])).unwrap(),
        [1, 2, 3]
    );
    assert_eq!(ranks(&[true; 2], &[], None, Some(&[1, 0])).unwrap(), [2, 1]);
}

#[test]
fn mixed_live_arrivals_match_the_frontier_event_order() {
    let mut random = 0x5a17_9417u64;
    let mut next = || {
        random = random
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        (random >> 32) as usize
    };
    for len in 0..64 {
        for _ in 0..24 {
            let live: Vec<_> = (0..len).map(|_| next() % 4 != 0).collect();
            let mut members: Vec<_> = (0..len).filter(|_| next() % 3 == 0).collect();
            for index in 0..members.len() {
                let other = next() % members.len();
                members.swap(index, other);
            }
            let mut frontiers: Vec<_> = (0..len).collect();
            let mut sequence = vec![0usize; len];
            for (index, &member) in members.iter().enumerate() {
                frontiers[member] = next() % len;
                sequence[member] = index + 1;
            }
            let mut events: Vec<_> = (0..len)
                .filter(|&file| live[file])
                .map(|file| (frontiers[file], sequence[file], file))
                .collect();
            events.sort_unstable();
            let mut expected = vec![0; len];
            for (index, &(_, _, file)) in events.iter().enumerate() {
                expected[file] = index as u32 + 1;
            }
            assert_eq!(
                ranks(&live, &members, None, Some(&frontiers)).unwrap(),
                expected
            );
        }
    }
}
