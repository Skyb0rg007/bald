use bald_cache_codec::Cursor;
use bald_pe_incr_roots::{Action, Root, Roots};

#[test]
fn absent_directories_and_updates_consume_no_bytes() {
    for action in [
        Action::Entry,
        Action::Required,
        Action::Export(32),
        Action::Conditional,
    ] {
        let roots = Roots::record([Root { key: 1, action }].into_iter());
        let mut bytes = Vec::new();
        roots.encode(&mut bytes);
        assert_eq!(bytes.len(), 8 + 40);
        roots.encode_updates(&mut bytes);
        assert_eq!(bytes.len(), 8 + 40);
        // The next state field belongs to the caller, even when zero.
        bytes.extend_from_slice(&[0; 8]);
        let mut cursor = Cursor::new(&bytes);
        let mut borrowed = Roots::parse(&mut cursor).unwrap();
        borrowed.read_updates(&mut cursor).unwrap();
        assert_eq!(cursor.array::<8>(), Some([0; 8]));
        assert!(cursor.is_done());
    }
}

#[test]
fn borrowed_actions_preserve_all_fields_and_unknown_obligations() {
    let entries = [
        Root {
            key: 0,
            action: Action::Entry,
        },
        Root {
            key: 1,
            action: Action::Export(u32::MAX),
        },
        Root {
            key: 1,
            action: Action::Pointer(99),
        },
        Root {
            key: 2,
            action: Action::Required,
        },
        Root {
            key: 3,
            action: Action::Selection,
        },
        Root {
            key: 4,
            action: Action::Unknown,
        },
        Root {
            key: 4,
            action: Action::Entry,
        },
        Root {
            key: u128::MAX,
            action: Action::Alias(u128::MAX),
        },
    ];
    let roots = Roots::record(entries.into_iter().chain([entries[0]]));
    let mut bytes = Vec::new();
    roots.encode(&mut bytes);
    let mut cursor = Cursor::new(&bytes);
    let borrowed = Roots::parse(&mut cursor).unwrap();
    assert!(cursor.is_done());
    assert_eq!(borrowed.all().count(), entries.len());
    for entry in entries {
        assert!(borrowed.for_key(entry.key).any(|row| row == entry));
    }
    assert!(borrowed.covered(1));
    assert!(!borrowed.covered(4));
    assert!(!borrowed.covered(5));
    for end in 0..bytes.len() {
        assert!(Roots::parse(&mut Cursor::new(&bytes[..end])).is_none());
    }
}
#[test]
fn malformed_tags_reserved_bits_arguments_and_order_decline() {
    let roots = Roots::record(
        [
            Root {
                key: 1,
                action: Action::Export(7),
            },
            Root {
                key: 2,
                action: Action::Entry,
            },
        ]
        .into_iter(),
    );
    let mut bytes = Vec::new();
    roots.encode(&mut bytes);
    for (at, value) in [(8 + 16, 7), (8 + 17, 1), (8 + 24 + 4, 1), (8 + 40, 0)] {
        let mut damaged = bytes.clone();
        damaged[at] = value;
        assert!(
            Roots::parse(&mut Cursor::new(&damaged)).is_none(),
            "offset {at}"
        );
    }
}

#[test]
fn exact_private_directories_and_sparse_source_updates_round_trip() {
    let mut roots = Roots::record(
        [
            Root {
                key: 11,
                action: Action::PrivateSection {
                    owner: 3,
                    section: u128::MAX,
                },
            },
            Root {
                key: 12,
                action: Action::Alias(11),
            },
            Root {
                key: 12,
                action: Action::BoundarySource {
                    owner: 2,
                    section: 99,
                    symbol: Some(0),
                },
            },
            Root {
                key: 20,
                action: Action::Alias(11),
            },
            Root {
                key: 20,
                action: Action::SectionBoundary {
                    owner: 3,
                    section: 101,
                    symbol: Some(0xfffffe),
                },
            },
        ]
        .into_iter(),
    );
    roots.set_boundary(12, 0, 0);
    roots.set_boundary(20, 32, 32);
    roots.set_private_size(11, 32);
    roots.suppress(12, true);
    let mut bytes = Vec::new();
    roots.encode(&mut bytes);
    roots.encode_updates(&mut bytes);
    let mut cursor = Cursor::new(&bytes);
    let mut decoded = Roots::parse(&mut cursor).unwrap();
    decoded.read_updates(&mut cursor).unwrap();
    assert!(cursor.is_done());
    assert!(decoded.has_private_sections());
    assert!(decoded.has_boundary_sources());
    assert!(decoded.valid_owners(4));
    assert!(!decoded.valid_owners(3));
    assert_eq!(
        decoded
            .private_for_owner(3)
            .map(|r| r.key)
            .collect::<Vec<_>>(),
        [11]
    );
    assert_eq!(
        decoded
            .sources_for_owner(2)
            .map(|r| r.key)
            .collect::<Vec<_>>(),
        [12]
    );
    assert_eq!(
        decoded.aliases_for(11).map(|r| r.key).collect::<Vec<_>>(),
        [20]
    );
    assert!(decoded.owned_boundary(20));
    assert_eq!(decoded.boundary(20), Some((32, 32)));
    assert_eq!(decoded.private_size(11), Some(32));
    for end in 0..bytes.len() {
        let mut cursor = Cursor::new(&bytes[..end]);
        assert!(
            Roots::parse(&mut cursor)
                .and_then(|mut r| r.read_updates(&mut cursor))
                .is_none(),
            "accepted {end}"
        );
    }
}

#[test]
fn sealed_defaults_stay_borrowed_and_only_changed_values_enter_the_tail() {
    let mut roots = Roots::record((0..4096u128).flat_map(|i| {
        [
            Root {
                key: i * 2,
                action: Action::PrivateSection {
                    owner: 0,
                    section: i,
                },
            },
            Root {
                key: i * 2 + 1,
                action: Action::SectionBoundary {
                    owner: 0,
                    section: i,
                    symbol: None,
                },
            },
        ]
    }));
    for i in 0..4096u128 {
        roots.set_private_size(i * 2, 100);
        roots.set_boundary(i * 2 + 1, 100, 100);
    }
    roots.seal();
    let mut prefix = Vec::new();
    roots.encode(&mut prefix);
    let mut cursor = Cursor::new(&prefix);
    let mut decoded = Roots::parse(&mut cursor).unwrap();
    assert!(cursor.is_done());
    assert_eq!(decoded.boundary(8191), Some((100, 100)));
    assert_eq!(decoded.private_size(8190), Some(100));
    let mut tail = Vec::new();
    decoded.encode_updates(&mut tail);
    assert_eq!(tail.len(), 24);
    decoded.set_boundary(8191, 200, 200);
    decoded.set_private_size(8190, 200);
    tail.clear();
    decoded.encode_updates(&mut tail);
    assert_eq!(tail.len(), 24 + 24 + 20);
    let mut roundtrip = Roots::parse(&mut Cursor::new(&prefix)).unwrap();
    let mut cursor = Cursor::new(&tail);
    roundtrip.read_updates(&mut cursor).unwrap();
    assert!(cursor.is_done());
    assert_eq!(roundtrip.boundary(8191), Some((200, 200)));
    assert_eq!(roundtrip.private_size(8190), Some(200));
    assert_eq!(roundtrip.boundary(1), Some((100, 100)));
    roundtrip.set_boundary(8191, 100, 100);
    roundtrip.set_private_size(8190, 100);
    tail.clear();
    roundtrip.encode_updates(&mut tail);
    assert_eq!(tail.len(), 24);
}

#[test]
fn topology_rows_preserve_owner_namespace_alignment_and_full_hash() {
    let entries = [
        Root {
            key: 1,
            action: Action::Topology {
                owner: 7,
                output: u16::MAX,
                alignment: 1 << 31,
                shape: u128::MAX,
            },
        },
        Root {
            key: 2,
            action: Action::TopologyOutput {
                output: u32::MAX,
                alignment: 8192,
            },
        },
    ];
    let roots = Roots::record(entries.into_iter());
    let mut bytes = Vec::new();
    roots.encode(&mut bytes);
    let mut cursor = Cursor::new(&bytes);
    let borrowed = Roots::parse(&mut cursor).unwrap();
    assert!(cursor.is_done());
    assert_eq!(borrowed.all().collect::<Vec<_>>(), entries);
    assert_eq!(
        borrowed.sources_for_owner(7).collect::<Vec<_>>(),
        [entries[0]]
    );
    let mut broken = bytes.clone();
    broken[8 + 23] = 32;
    assert!(Roots::parse(&mut Cursor::new(&broken)).is_none());
}

#[test]
fn conditional_fallbacks_do_not_erase_unknown_or_required_obligations() {
    let roots = Roots::record(
        [
            Root {
                key: 10,
                action: Action::Conditional,
            },
            Root {
                key: 11,
                action: Action::Conditional,
            },
            Root {
                key: 11,
                action: Action::Unknown,
            },
            Root {
                key: 12,
                action: Action::Conditional,
            },
            Root {
                key: 12,
                action: Action::Required,
            },
        ]
        .into_iter(),
    );
    let mut bytes = Vec::new();
    roots.encode(&mut bytes);
    let decoded = Roots::parse(&mut Cursor::new(&bytes)).unwrap();
    assert!(decoded.covered(10));
    assert!(!decoded.value_cell(10));
    assert!(!decoded.covered(11));
    assert!(decoded.value_cell(12));
    assert!(decoded.for_key(12).any(|r| r.action == Action::Required));
    for at in [8 + 17, 8 + 24] {
        let mut bad = bytes.clone();
        bad[at] = 1;
        assert!(Roots::parse(&mut Cursor::new(&bad)).is_none());
    }
}

#[test]
fn transient_numeric_users_do_not_change_recorded_root_bytes() {
    let mut roots = Roots::record(
        [Root {
            key: 1,
            action: Action::Required,
        }]
        .into_iter(),
    );
    let mut before = Vec::new();
    roots.encode(&mut before);
    roots.encode_updates(&mut before);
    roots.numeric_users = Some(Box::new(std::collections::BTreeMap::from([(
        1,
        vec![3, 17],
    )])));
    let mut after = Vec::new();
    roots.encode(&mut after);
    roots.encode_updates(&mut after);
    assert_eq!(before, after);
    let mut cursor = Cursor::new(&after);
    let mut reopened = Roots::parse(&mut cursor).unwrap();
    reopened.read_updates(&mut cursor).unwrap();
    assert!(cursor.is_done());
    assert!(reopened.numeric_users.is_none());
    assert!(reopened.covered(1));
}
