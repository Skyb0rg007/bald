mod reference;
use bald_cache_codec::Cursor;
use bald_pe_incr_ordered_state::{Groups, Owner, Proof, Row};

#[test]
fn variable_owner_blocks_and_appended_updates_keep_the_legacy_bytes() {
    let owners = [
        Owner {
            id: 1,
            groups: 1,
            shapes: [[1; 16], [0; 16]],
        },
        Owner {
            id: 3,
            groups: 2,
            shapes: [[0; 16], [3; 16]],
        },
        Owner {
            id: 7,
            groups: 3,
            shapes: [[7; 16], [8; 16]],
        },
    ];
    for count in [0, 1, 2, 9, 257] {
        let mut rows: [Vec<Row>; 2] = std::array::from_fn(|_| Vec::new());
        for ordinal in 0..count {
            for owner in owners.iter().rev() {
                for (id, rows) in rows.iter_mut().enumerate() {
                    if owner.groups & (1 << id) == 0 {
                        continue;
                    }
                    rows.push(Row {
                        owner: owner.id,
                        ordinal,
                        output: id as u32,
                        alignment: 1 << (ordinal % 14),
                        offset: u64::MAX - 4096 + u64::from(ordinal),
                        len: if ordinal % 3 == 0 { 0 } else { 8 },
                        key: [
                            vec![0xff, 0],
                            ordinal.to_le_bytes().to_vec(),
                            vec![0xfe; ordinal as usize % 17],
                        ]
                        .concat(),
                        name: if id == 0 {
                            b".tls$M".to_vec()
                        } else {
                            b".CRT$XLM".to_vec()
                        },
                        definitions: (0..ordinal % 8)
                            .map(|n| ((1u128 << 100) + u128::from(n), n))
                            .collect(),
                    });
                }
            }
        }
        let proof = Proof::record([&rows[0], &rows[1]], &owners);
        assert_eq!(
            proof.bytes(),
            reference::record([&rows[0], &rows[1]], &owners)
        );
        let mut groups = Groups::new(Proof::borrowed(proof.bytes()).unwrap());
        groups.extents = [Some((3, 1u64 << 40, 8192)), Some((4, 16, 32))];
        for owner in owners {
            groups.updates.insert(owner.id, owner);
            groups.changed_rows.insert(
                owner.id,
                std::array::from_fn(|id| {
                    rows[id]
                        .iter()
                        .filter(|r| r.owner == owner.id)
                        .cloned()
                        .collect()
                }),
            );
        }
        // A retired owner's empty blocks still carry their counted payloads.
        groups.updates.insert(
            8,
            Owner {
                id: 8,
                groups: 0,
                shapes: [[0; 16]; 2],
            },
        );
        for prefix in [Vec::new(), vec![0x5a; 7], vec![0xff; 4097]] {
            let mut expected = prefix.clone();
            reference::updates(&groups, &mut expected);
            let mut actual = prefix.clone();
            groups.encode_updates(&mut actual);
            assert_eq!(actual, expected);
            assert_eq!(&actual[..prefix.len()], prefix);
            let mut cursor = Cursor::new(&actual[prefix.len()..]);
            let restored =
                Groups::decode_updates(Proof::borrowed(proof.bytes()).unwrap(), &mut cursor, 9)
                    .unwrap();
            assert!(cursor.is_done());
            assert_eq!(restored.updates, groups.updates);
            assert_eq!(restored.extents, groups.extents);
            for owner in owners {
                assert_eq!(
                    restored.changed_rows[&owner.id],
                    groups.changed_rows[&owner.id]
                );
            }
            assert!(restored.changed_rows[&8].iter().all(Vec::is_empty));
        }
    }
    assert!(Proof::record([&[], &[]], &[]).bytes().is_empty());
}
