use bald_cache_codec::Cursor;
use bald_pe_incr_ordered_state::{Groups, Owner, Proof};
use std::collections::BTreeMap;
fn owner(id: u32, groups: u8) -> Owner {
    Owner {
        id,
        groups,
        shapes: [[id as u8; 16], [0xa5; 16]],
    }
}
// The original tree-based algorithm, retained as a malformed-input oracle too.
fn reference(groups: &Groups<'_>, mask: u8, count: usize) -> Option<Vec<u32>> {
    let mut owners = BTreeMap::new();
    if !groups.proof.bytes().is_empty() {
        let mut c = Cursor::new(groups.proof.bytes().strip_prefix(b"BPEORDR4")?);
        for row in c.blob()?.as_chunks::<72>().0 {
            let id = u32::from_le_bytes(row[..4].try_into().ok()?);
            if id as usize >= count || owners.last_key_value().is_some_and(|(&old, _)| old >= id) {
                return None;
            }
            owners.insert(id, groups.proof.owner(id)??);
        }
    }
    owners.extend(groups.updates.iter().map(|(&id, &o)| (id, o)));
    Some(
        owners
            .into_values()
            .filter(|o| o.groups & mask != 0)
            .map(|o| o.id)
            .collect(),
    )
}
#[test]
fn replacements_retirements_and_new_owners_preserve_sorted_selection() {
    let proof = Proof::record(
        [&[], &[]],
        &[owner(0, 1), owner(2, 2), owner(4, 3), owner(6, 1)],
    );
    let mut groups = Groups::new(proof);
    for o in [
        owner(0, 0),
        owner(1, 2),
        owner(2, 1),
        owner(4, 0),
        owner(5, 3),
        owner(6, 2),
        owner(9, 1),
    ] {
        groups.updates.insert(o.id, o);
    }
    for (mask, expected) in [
        (0, vec![]),
        (1, vec![2, 5, 9]),
        (2, vec![1, 5, 6]),
        (3, vec![1, 2, 5, 6, 9]),
        (4, vec![]),
    ] {
        assert_eq!(groups.participants(mask, 10), Some(expected));
    }
    // Updates are a public map: merge by map key, return the stored Owner.id.
    groups.updates.insert(7, owner(70, 2));
    assert_eq!(groups.participants(3, 10), Some(vec![1, 2, 5, 6, 70, 9]));
}
#[test]
fn participant_merge_matches_original_across_sparse_and_dense_histories() {
    let mut random = 7u64;
    let mut next = || {
        random = random.wrapping_mul(6364136223846793005).wrapping_add(1);
        (random >> 32) as u32
    };
    for n in 0..64u32 {
        let owners: Vec<_> = (0..n)
            .map(|i| owner(i * 3 + 1, 1 + (next() % 3) as u8))
            .collect();
        let mut groups = Groups::new(Proof::record([&[], &[]], &owners));
        for _ in 0..128 {
            let id = next() % 200;
            groups.updates.insert(
                id,
                owner(
                    if next() % 7 == 0 { id + 1000 } else { id },
                    (next() % 4) as u8,
                ),
            );
            for mask in [0, 1, 2, 3, 4, 255] {
                for count in [0, n as usize, n as usize * 3 + 3] {
                    assert_eq!(
                        groups.participants(mask, count),
                        reference(&groups, mask, count)
                    );
                }
            }
        }
    }
}
#[test]
fn corrupt_seed_rows_are_rejected_even_when_replaced_or_filtered_out() {
    let original = Proof::record([&[], &[]], &[owner(1, 1), owner(5, 3)]);
    let mut variants = Vec::new();
    for (offset, bytes) in [
        (16, u32::MAX.to_le_bytes().to_vec()),
        (88, 1u32.to_le_bytes().to_vec()),
        (20, vec![0]),
        (20, vec![4]),
        (21, vec![1]),
        (22, vec![1]),
        (23, vec![1]),
    ] {
        let mut bad = original.bytes().to_vec();
        bad[offset..offset + bytes.len()].copy_from_slice(&bytes);
        variants.push(bad);
    }
    let mut reversed = original.bytes().to_vec();
    let first = reversed[16..88].to_vec();
    let second = reversed[88..160].to_vec();
    reversed[16..88].copy_from_slice(&second);
    reversed[88..160].copy_from_slice(&first);
    variants.push(reversed);
    for bytes in variants {
        let mut groups = Groups::new(Proof::borrowed(&bytes).unwrap());
        for id in [1, 5, u32::MAX] {
            groups.updates.insert(id, owner(id, 0));
        }
        for mask in [0, 1, 2, 3, 4, 255] {
            assert_eq!(reference(&groups, mask, 10), None);
            assert_eq!(groups.participants(mask, 10), None);
        }
    }
    let groups = Groups::new(original);
    assert_eq!(groups.participants(0, 5), None);
}
