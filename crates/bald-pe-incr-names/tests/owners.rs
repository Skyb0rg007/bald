use bald_cache_codec::Cursor;
use bald_pe_incr_model::Resolved;
use bald_pe_incr_names::{Entry, Names};

#[test]
fn borrowed_lookup_preserves_values_and_owner_tags_at_boundaries() {
    let entries = [
        Entry {
            key: 0,
            resolved: Resolved::Defined {
                rva: 0,
                out: u32::MAX,
            },
            owner: Some(0),
        },
        Entry {
            key: 1,
            resolved: Resolved::Defined {
                rva: u64::MAX,
                out: 7,
            },
            owner: Some(0xfffffe),
        },
        Entry {
            key: 2,
            resolved: Resolved::Absolute(23),
            owner: Some(0),
        },
        Entry {
            key: 3,
            resolved: Resolved::Address(37),
            owner: None,
        },
        Entry {
            key: u128::MAX,
            resolved: Resolved::Gone,
            owner: None,
        },
    ];
    let table = Names::record(entries.iter().copied());
    let mut bytes = Vec::new();
    table.encode(&mut bytes);
    let mut c = Cursor::new(&bytes);
    let borrowed = Names::parse(&mut c).unwrap();
    assert!(c.is_done());
    assert_eq!(
        borrowed.iter().collect::<Vec<_>>(),
        entries
            .iter()
            .map(|e| (e.key, e.resolved))
            .collect::<Vec<_>>()
    );
    assert_eq!(borrowed.owner(0), Some(0));
    assert_eq!(borrowed.owner(1), Some(0xfffffe));
    assert_eq!(borrowed.owner(2), None);
    for (i, e) in entries.iter().enumerate() {
        assert_eq!(borrowed.search(e.key), Ok(i));
        assert_eq!(borrowed.get(i), Some((e.key, e.resolved)));
    }
    assert_eq!(borrowed.search(4), Err(4));
    assert!(borrowed.get(5).is_none());
    for end in 0..bytes.len() {
        assert!(Names::parse(&mut Cursor::new(&bytes[..end])).is_none());
    }
}
#[test]
fn malformed_order_and_nondefinition_owner_bits_are_rejected() {
    let table = Names::record(
        [
            Entry {
                key: 3,
                resolved: Resolved::Absolute(1),
                owner: None,
            },
            Entry {
                key: 2,
                resolved: Resolved::Gone,
                owner: None,
            },
        ]
        .into_iter(),
    );
    let mut bytes = Vec::new();
    table.encode(&mut bytes);
    assert!(Names::parse(&mut Cursor::new(&bytes)).is_none());
    let table = Names::record(
        [Entry {
            key: 3,
            resolved: Resolved::Absolute(1),
            owner: None,
        }]
        .into_iter(),
    );
    bytes.clear();
    table.encode(&mut bytes);
    bytes[8 + 16 + 5] = 1;
    assert!(Names::parse(&mut Cursor::new(&bytes)).is_none());
}
