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
        (8, u32::MAX),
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

// Decode the wire bitmap and 12-byte coordinates without using GlobalsHash.
fn lookup(stream: &[u8], bucket: usize) -> Vec<u32> {
    let word = |at| u32::from_le_bytes(stream[at..at + 4].try_into().unwrap()) as usize;
    let records = word(8) / 8;
    let bitmap = 16 + records * 8;
    let occupied: Vec<_> = (0..4096)
        .filter(|b| word(bitmap + b / 32 * 4) & (1 << (b % 32)) != 0)
        .collect();
    let Some(i) = occupied.iter().position(|b| *b == bucket) else {
        return vec![];
    };
    let first = word(bitmap + 516 + i * 4) / 12;
    let last = if i + 1 == occupied.len() {
        records
    } else {
        word(bitmap + 516 + (i + 1) * 4) / 12
    };
    (first..last)
        .map(|r| (word(16 + r * 8) - 1) as u32)
        .collect()
}

#[test]
fn every_bucket_and_collision_remains_reachable_after_serialized_restart() {
    use bald_pdb_model::hash_string_v1;
    let mut names: Vec<Vec<u8>> = Vec::new();
    let mut occupied = vec![false; 4096];
    for i in 0..500_000 {
        let name = format!("scope::{i:08x}").into_bytes();
        let bucket = hash_string_v1(&name) as usize % 4096;
        if !occupied[bucket] {
            occupied[bucket] = true;
            names.push(name);
        }
        if occupied.iter().all(|b| *b) {
            break;
        }
    }
    assert!(occupied.iter().all(|b| *b));
    names.extend([b"Case".to_vec(), b"case".to_vec(), "λ".as_bytes().to_vec()]);
    for len in [
        bald_pdb_index::index::MAX_RECORD_NAME - 1,
        bald_pdb_index::index::MAX_RECORD_NAME,
        bald_pdb_index::index::MAX_RECORD_NAME + 1,
    ] {
        names.push(vec![b'x'; len]);
    }
    for removed in [false, true, false] {
        let entries: Vec<_> = names
            .iter()
            .enumerate()
            .filter(|(i, _)| !removed || i % 3 != 0)
            .map(|(i, n)| Entry {
                name: n,
                offset: (i * 4) as u32,
            })
            .collect();
        let full = hash_stream(&entries).unwrap();
        let saved = GlobalsHash::parse(&full).unwrap().encode().unwrap();
        assert_eq!(saved, full);
        for entry in &entries {
            assert!(
                lookup(&saved, hash_string_v1(entry.name) as usize % 4096).contains(&entry.offset)
            );
        }
    }
}

#[test]
fn partial_public_address_map_requires_safe_fallback() {
    use crate::globals::replace_publics;
    let hash = hash_stream(&[]).unwrap();
    let mut psi = vec![0u8; 28];
    psi[..4].copy_from_slice(&(hash.len() as u32).to_le_bytes());
    psi[4..8].copy_from_slice(&1u32.to_le_bytes());
    psi.extend(hash);
    psi.push(0);
    let mut records = vec![];
    assert!(replace_publics(&psi, &mut records, &[], Some(&|_| false)).is_err());
    assert!(records.is_empty());
}
