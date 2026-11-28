use bald_binary_read::endian::Endian;
use bald_ctf_link::{Input, merge};
use bald_ctf_types::{Kind, Limits};
use bald_ctf_validate::validate;
use bald_fuzz::native_ctf_structured::{container, exercise};

#[test]
fn valid_structured_seeds_reach_all_three_merge_paths() {
    for data in [vec![], vec![0], vec![2, 0, 1, 0], vec![2, 1, 0, 1]] {
        assert!(validate(&container(&data, 0), Limits::default()).is_ok());
        assert_eq!(exercise(&data), 3);
    }
}

#[test]
fn generator_covers_both_endians_and_parent_child_archives() {
    let be = container(&[2, 1, 0, 1], 0);
    assert_eq!(be.entries.len(), 2);
    assert_eq!(be.entries[0].dictionary.endian, Endian::Big);
    assert!(be.entries[1].dictionary.parent.is_some());
    let le = container(&[2, 0, 1, 0], 0);
    assert_eq!(le.entries.len(), 1);
    assert_eq!(le.entries[0].dictionary.endian, Endian::Little);
}

#[test]
fn distinct_generated_graphs_reach_private_conflict_emission() {
    // A named struct refers through a qualifier to itself. The second unit
    // switches Volatile to Const, so the recursive definitions must stay apart.
    let seed = [3, 0, 1, 0, 6, 1, 1, 1, 4, 0, 3, 1, 0, 0, 11, 2, 0, 0];
    let first = container(&seed, 0);
    let second = container(&seed, 1);
    assert_ne!(first, second);
    let merged = merge(
        vec![Input { name: b"one.c".to_vec(), container: first }, Input { name: b"two.c".to_vec(), container: second }],
        Limits::default(),
    )
    .unwrap();
    assert_eq!(merged.entries.iter().filter(|entry| entry.dictionary.parent.is_some()).count(), 2);
    assert_eq!(exercise(&seed), 3);
}

#[test]
fn metadata_size_boundaries_complete_all_contracts_in_both_endians() {
    for (choice, size) in [16, (1 << 29) - 1, 1 << 29, (1 << 29) + 1, 1 << 32].into_iter().enumerate() {
        for endian in [0, 1] {
            for kind in [6, 7] {
                let seed = [1, endian, 0, 1, kind + choice as u8 * 15, 1, 1, 2, 1, 1, 1];
                let graph = container(&seed, 0);
                match graph.entries[0].dictionary.types[1].kind {
                    Kind::Struct { size: actual, .. } | Kind::Union { size: actual, .. } => assert_eq!(actual, size),
                    _ => panic!("seed must reach aggregate storage metadata"),
                }
                assert_eq!(exercise(&seed), 3);
            }
        }
    }
}
