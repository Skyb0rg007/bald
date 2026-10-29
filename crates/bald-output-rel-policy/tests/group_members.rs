use bald_output_rel_policy::dedup_group_members;
use std::collections::BTreeSet;
#[test]
fn groups_retain_each_output_once_in_first_occurrence_order() {
    for len in [0, 1, 2, 8, 257, 8192] {
        for stride in [1, 2, 17, 103] {
            let mut entries: Vec<_> = (0..len).map(|i| (i * stride + i / 7) % 257).collect();
            let mut seen = BTreeSet::new();
            let expected: Vec<_> = entries
                .iter()
                .copied()
                .filter(|x| seen.insert(*x))
                .collect();
            dedup_group_members(&mut entries);
            assert_eq!(entries, expected);
            dedup_group_members(&mut entries);
            assert_eq!(entries, expected);
        }
    }
    let mut increasing: Vec<_> = (0..8192).collect();
    dedup_group_members(&mut increasing);
    assert_eq!(increasing, (0..8192).collect::<Vec<_>>());
}
