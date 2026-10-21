use bald_cache_codec::Cursor;
use bald_pe_incr_model::Resolved;
use bald_pe_incr_names::{Entry, Names};
fn table() -> Names<'static> {
    Names::record(
        [
            Entry {
                key: 1,
                resolved: Resolved::Defined {
                    rva: 0,
                    out: u32::MAX,
                },
                owner: Some(0xfffffe),
            },
            Entry {
                key: 2,
                resolved: Resolved::Absolute(0),
                owner: None,
            },
            Entry {
                key: 3,
                resolved: Resolved::Address(17),
                owner: None,
            },
            Entry {
                key: 4,
                resolved: Resolved::Gone,
                owner: None,
            },
            Entry {
                key: 9,
                resolved: Resolved::Defined {
                    rva: u64::MAX,
                    out: 7,
                },
                owner: None,
            },
        ]
        .into_iter(),
    )
}
fn wire(table: &Names<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    table.encode(&mut out);
    out
}
#[test]
fn exact_namespace_flags_share_rows_without_changing_values_or_owner_bits() {
    let mut names = table();
    let before = wire(&names);
    let values = names.iter().collect::<Vec<_>>();
    assert!([1, 2, 3, 4, 9].into_iter().all(|k| !names.strong(k)));
    assert!(names.mark_strong([1, 2, 3, 4].into_iter()));
    let bytes = wire(&names);
    let mut expected = before;
    let header = bytes.len() - names.len() * 32;
    for i in 0..4 {
        expected[header + i * 32 + 16] |= 4;
    }
    assert_eq!(bytes, expected);
    let mut cursor = Cursor::new(&bytes);
    let decoded = Names::parse(&mut cursor).unwrap();
    assert!(cursor.is_done());
    assert_eq!(decoded.iter().collect::<Vec<_>>(), values);
    assert_eq!(decoded.owner(0), Some(0xfffffe));
    assert!([1, 2, 3, 4].into_iter().all(|k| decoded.strong(k)));
    assert!([0, 5, 9, u128::MAX].into_iter().all(|k| !decoded.strong(k)));
}
#[test]
fn incomplete_duplicate_or_unsorted_sets_never_partially_change_the_prefix() {
    let mut names = table();
    assert!(names.mark_strong([1].into_iter()));
    let old = wire(&names);
    for keys in [vec![2, 999], vec![3, 2], vec![2, 2], vec![0]] {
        assert!(!names.mark_strong(keys.into_iter()));
        assert_eq!(wire(&names), old);
    }
    assert!(names.mark_strong(std::iter::empty()));
    assert_eq!(wire(&names), old);
    assert!(!Names::default().mark_strong([1].into_iter()));
}
#[test]
fn reserved_low_flags_and_nondefinition_owner_bits_remain_invalid() {
    let mut names = table();
    assert!(names.mark_strong([1, 2, 3, 4].into_iter()));
    let old = wire(&names);
    let header = old.len() - names.len() * 32;
    for bit in 3..8 {
        let mut bytes = old.clone();
        bytes[header + 16] |= 1 << bit;
        assert!(Names::parse(&mut Cursor::new(&bytes)).is_none());
    }
    for row in 1..4 {
        let mut bytes = old.clone();
        bytes[header + row * 32 + 21] = 1;
        assert!(Names::parse(&mut Cursor::new(&bytes)).is_none());
    }
}

#[test]
fn proved_owner_rows_are_identical_to_the_exact_sorted_key_subset() {
    let original = Names::record(
        [
            Entry {
                key: 1,
                resolved: Resolved::Defined {
                    rva: 11,
                    out: u32::MAX,
                },
                owner: Some(0),
            },
            Entry {
                key: 2,
                resolved: Resolved::Defined { rva: 22, out: 3 },
                owner: Some(7),
            },
            Entry {
                key: 3,
                resolved: Resolved::Defined { rva: 33, out: 4 },
                owner: Some(0xfffffe),
            },
            Entry {
                key: 4,
                resolved: Resolved::Absolute(44),
                owner: Some(0),
            },
            Entry {
                key: 5,
                resolved: Resolved::Defined { rva: 55, out: 5 },
                owner: None,
            },
        ]
        .into_iter(),
    );
    let mut generic = original.clone();
    assert!(generic.mark_strong([1, 3].into_iter()));
    let mut owned = original;
    assert!(owned.mark_owners_strong(|owner| owner == 0 || owner == 0xfffffe));
    assert_eq!(wire(&owned), wire(&generic));
    let bytes = wire(&owned);
    let mut borrowed = Names::parse(&mut Cursor::new(&bytes)).unwrap();
    assert!(!borrowed.mark_owners_strong(|_| true));
    assert_eq!(wire(&borrowed), bytes);
}
