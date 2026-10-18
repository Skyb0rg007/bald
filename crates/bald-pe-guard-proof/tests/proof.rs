use bald_pe_guard_proof::{Proof, Rows};
use std::collections::BTreeMap;

#[test]
fn compressed_owner_and_target_indexes_match_an_independent_multiset() {
    let mut owners: [Vec<(u32, u32)>; 5] = std::array::from_fn(|_| Vec::new());
    let mut counts: [Vec<(u32, u32)>; 5] = std::array::from_fn(|_| Vec::new());
    for kind in 0..5 {
        let mut expected = BTreeMap::new();
        for owner in 0..31 {
            for index in 0..107 {
                let rva = 0x1000 + ((owner * 17 + index * 13 + kind as u32 * 31) % 1087) * 16;
                owners[kind].push((owner, rva));
                *expected.entry(rva).or_insert(0) += 1;
            }
        }
        owners[kind].push((u32::MAX, 0x1000));
        *expected.entry(0x1000).or_insert(0) += 1;
        counts[kind] = expected.into_iter().collect();
    }
    let proof = Proof::record(
        std::array::from_fn(|i| owners[i].as_slice()),
        std::array::from_fn(|i| counts[i].as_slice()),
    );
    let borrowed = Proof::borrowed(proof.bytes()).unwrap();
    assert_eq!(proof, borrowed);
    for kind in 0..5 {
        let table = borrowed.table(kind).unwrap();
        for owner in [0, 1, 17, 30, 31, u32::MAX] {
            let mut expected: Vec<u32> = owners[kind]
                .iter()
                .filter(|row| row.0 == owner)
                .map(|row| row.1)
                .collect();
            expected.sort_unstable();
            let rows = table.owner(owner).unwrap();
            assert_eq!(rows.values().unwrap(), expected);
            assert!(rows.same(&Rows::new(expected)));
        }
        let wanted: Vec<u32> = (0..0x6000).step_by(7).collect();
        let expected: BTreeMap<u32, u32> = counts[kind].iter().copied().collect();
        assert_eq!(
            table.counts(&wanted).unwrap(),
            wanted
                .iter()
                .map(|rva| expected.get(rva).copied().unwrap_or(0))
                .collect::<Vec<_>>()
        );
    }
    assert!(proof.bytes().len() < owners.iter().map(|v| v.len() * 4).sum::<usize>() * 2);
}

#[test]
fn malformed_extents_and_changed_rows_cannot_authorize_retirement() {
    let mut rows = Rows::new(vec![0, 1, 1, 127, 128, u32::MAX]);
    assert_eq!(rows.values().unwrap(), [0, 1, 1, 127, 128, u32::MAX]);
    rows.hash[0] ^= 1;
    assert!(rows.values().is_none());
    let owners = [(0, 0x1000), (0, 0x1000), (1, 0x2000)];
    let counts = [(0x1000, 2), (0x2000, 1)];
    let proof = Proof::record([&owners, &[], &[], &[], &[]], [&counts, &[], &[], &[], &[]]);
    for end in 1..proof.bytes().len() {
        assert!(Proof::borrowed(&proof.bytes()[..end]).is_none());
    }
    assert_eq!(
        Proof::default().table(0).unwrap().counts(&[1, 2, 3]),
        Some(vec![0; 3])
    );
    assert!(proof.table(0).unwrap().counts(&[2, 1]).is_none());
}

#[test]
fn a_single_input_reuses_sorted_counts_without_losing_overlapping_roots() {
    let input = [
        (7, 0x3000),
        (7, 0x2000),
        (7, 0x2000),
        (u32::MAX, 0x4000),
        (u32::MAX, 0x2000),
        (u32::MAX, 0x2000),
    ];
    let counts = [(0x2000, 4), (0x3000, 1), (0x4000, 1)];
    let only_roots = [(u32::MAX, 0x1000), (u32::MAX, 0x1000)];
    let proof = Proof::record(
        [&input, &only_roots, &[], &[], &[]],
        [&counts, &[(0x1000, 2)], &[], &[], &[]],
    );
    let table = proof.table(0).unwrap();
    assert_eq!(
        table.owner(7).unwrap().values(),
        Some(vec![0x2000, 0x2000, 0x3000])
    );
    assert_eq!(
        table.owner(u32::MAX).unwrap().values(),
        Some(vec![0x2000, 0x2000, 0x4000])
    );
    assert_eq!(
        proof.table(1).unwrap().owner(u32::MAX).unwrap().values(),
        Some(vec![0x1000, 0x1000])
    );
}
