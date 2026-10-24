use crate::globals::GlobalsHash;
use bald_pdb_index::index::{Entry, hash_stream};

#[test]
fn malformed_bucket_coordinates_are_rejected() {
    let original = hash_stream(&[
        Entry {
            name: b"one",
            offset: 0,
        },
        Entry {
            name: b"two",
            offset: u32::MAX - 1,
        },
    ])
    .unwrap();
    assert_eq!(
        GlobalsHash::parse(&original).unwrap().encode().unwrap(),
        original
    );
    let bitmap = 32;
    let starts = bitmap + 516;
    let mut mutations = vec![
        (4, 0),
        (8, 15),
        (12, 516),
        (16, 0),
        (starts, 1),
        (starts, 12),
        (starts + 4, 0),
        (bitmap + 512, 1),
    ];
    mutations.push((starts + 4, u32::MAX));
    for (at, value) in mutations {
        let mut bad = original.clone();
        bad[at..at + 4].copy_from_slice(&value.to_le_bytes());
        assert!(
            GlobalsHash::parse(&bad).is_err(),
            "accepted mutation at {at} = {value}"
        );
    }
    for len in 0..original.len() {
        assert!(
            GlobalsHash::parse(&original[..len]).is_err(),
            "accepted prefix {len}"
        );
    }
    let mut trailing = original.clone();
    trailing.push(0);
    assert!(GlobalsHash::parse(&trailing).is_err());
    assert!(
        hash_stream(&[Entry {
            name: b"overflow",
            offset: u32::MAX
        }])
        .is_err()
    );
    let empty = hash_stream(&[]).unwrap();
    assert_eq!(GlobalsHash::parse(&empty).unwrap().encode().unwrap(), empty);
}
