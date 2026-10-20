use bald_pe_incr_pseudo_state::{Site, Table, View, record, runtime_table};
use std::collections::BTreeMap;
fn site(import: u128, rva: u32, bits: u32) -> Site {
    Site {
        import,
        source: import + 100,
        section: 17,
        offset: 8,
        bits,
        rva,
        ordinal: 2,
    }
}
fn table(used: u32) -> Table {
    Table {
        output: 3,
        rva: 0x3000,
        used,
        capacity: used + 9,
    }
}

#[test]
fn runtime_wire_matches_the_published_v2_header_and_triples() {
    let rows = [
        site(17, 0x1018, 32),
        site(19, 0x1028, 64),
        site(17, 0x1018, 32),
    ];
    let bytes = runtime_table(&rows, |key| Some(if key == 17 { 0x4020 } else { 0x4030 })).unwrap();
    let expected: Vec<u8> = [
        0u32, 0, 1, 0x4020, 0x1018, 32, 0x4030, 0x1028, 64, 0x4020, 0x1018, 32,
    ]
    .into_iter()
    .flat_map(u32::to_le_bytes)
    .collect();
    assert_eq!(bytes, expected);
    assert_eq!(
        runtime_table(&[], |_| None).unwrap(),
        [0u32, 0, 1]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect::<Vec<_>>()
    );
    assert!(runtime_table(&rows, |_| None).is_none());
    let invalid = Site {
        bits: 16,
        ..rows[0]
    };
    assert!(runtime_table(&[invalid], |_| Some(0)).is_none());
}

#[test]
fn owners_with_identical_numeric_bindings_retain_distinct_source_identity() {
    let one = site(4, 0x1000, 32);
    let two = Site {
        source: one.source + 1,
        ..one
    };
    let owners = BTreeMap::from([(3, vec![one]), (2049, vec![two, one]), (9000, vec![])]);
    let bytes = record(table(3), [22, 23], 127, &owners).unwrap();
    let view = View::parse(&bytes).unwrap();
    assert_eq!(view.owners().collect::<Vec<_>>(), [3, 2049]);
    assert_eq!(view.sites(3).unwrap(), [one]);
    assert_eq!(view.sites(2049).unwrap(), [two, one]);
    assert_eq!(view.sites(9000).unwrap(), []);
    assert_eq!(view.changed(&BTreeMap::from([(3, vec![one])])), Some(false));
    assert_eq!(view.changed(&BTreeMap::from([(3, vec![two])])), Some(true));
    assert_eq!(view.changed(&BTreeMap::from([(3, vec![])])), Some(true));
    assert_eq!(view.table.end(), Some(0x3030));
    assert_eq!(view.bounds, [22, 23]);
}

#[test]
fn header_directory_and_owner_payloads_have_independent_integrity_checks() {
    let bytes = record(
        table(1),
        [2, 3],
        15,
        &BTreeMap::from([(2, vec![site(3, 0x1000, 64)])]),
    )
    .unwrap();
    for end in 0..bytes.len() {
        assert!(View::parse(&bytes[..end]).is_none());
    }
    for index in 0..136 {
        let mut changed = bytes.clone();
        changed[index] ^= 1;
        assert!(
            View::parse(&changed).is_none(),
            "accepted header/directory byte {index}"
        );
    }
    for index in 136..bytes.len() {
        let mut changed = bytes.clone();
        changed[index] ^= 1;
        let view = View::parse(&changed).unwrap();
        assert!(
            view.sites(2).is_none(),
            "accepted owner payload byte {index}"
        );
        assert_eq!(view.sites(999).unwrap(), []);
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(View::parse(&trailing).is_none());
}

#[test]
fn empty_mode_still_owns_bounds_and_never_uses_a_zero_byte_runtime_table() {
    let bytes = record(table(0), [2, 3], 15, &BTreeMap::new()).unwrap();
    let view = View::parse(&bytes).unwrap();
    assert_eq!(view.table.end(), Some(0x300c));
    assert_eq!(view.owners().count(), 0);
    assert!(
        record(
            Table {
                used: 1,
                ..table(0)
            },
            [2, 3],
            15,
            &BTreeMap::new()
        )
        .is_none()
    );
    assert!(
        record(
            Table {
                rva: u32::MAX - 5,
                ..table(0)
            },
            [2, 3],
            15,
            &BTreeMap::new()
        )
        .is_none()
    );
    assert!(record(table(0), [2, 3], 15, &BTreeMap::from([(u32::MAX, vec![])])).is_none());
}

#[test]
fn replacements_transfer_and_retire_owners_without_losing_other_sites() {
    let a = site(5, 0x1020, 32);
    let b = site(6, 0x1040, 64);
    let original = record(
        table(2),
        [2, 3],
        15,
        &BTreeMap::from([(1, vec![a]), (3, vec![b])]),
    )
    .unwrap();
    let old = View::parse(&original).unwrap();
    let replacements = BTreeMap::from([(1, vec![]), (7, vec![a, a])]);
    let next = old.replace(table(3), &replacements).unwrap();
    let view = View::parse(&next).unwrap();
    assert_eq!(view.owners().collect::<Vec<_>>(), [3, 7]);
    assert_eq!(view.sites(1).unwrap(), []);
    assert_eq!(view.sites(3).unwrap(), [b]);
    assert_eq!(view.sites(7).unwrap(), [a, a]);
    assert_eq!(view.owned, 15);
    assert!(view.valid_indices(8, 4));
    assert!(!view.valid_indices(7, 4));
    assert!(!view.valid_indices(8, 3));
    assert!(view.valid_extent(0x2000, 0x2000));
    assert!(!view.valid_extent(0x3001, 0x1000));
    assert!(!view.valid_extent(0x3000, 12));
    assert!(old.replace(table(2), &replacements).is_none());
    let mut corrupt = original.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    assert!(
        View::parse(&corrupt)
            .unwrap()
            .replace(table(0), &BTreeMap::from([(1, vec![]), (3, vec![])]))
            .is_none()
    );
}

#[test]
fn equal_values_do_not_confer_ownership_of_gnu_boundary_symbols() {
    let user = record(table(0), [2, 3], 15, &BTreeMap::new()).unwrap();
    let generated = record(table(0), [2, 3], 127, &BTreeMap::new()).unwrap();
    assert_eq!(
        View::parse(&user).unwrap().table,
        View::parse(&generated).unwrap().table
    );
    assert_eq!(View::parse(&user).unwrap().owned, 15);
    assert_eq!(View::parse(&generated).unwrap().owned, 127);
    assert!(record(table(0), [2, 3], 128, &BTreeMap::new()).is_none());
}
