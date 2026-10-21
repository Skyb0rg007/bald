use bald_pe_incr_pseudo_state::aliases::Alias;
use bald_pe_incr_pseudo_state::{Site, Table, View, record_with_aliases};
use std::collections::BTreeMap;
fn base(source: u128, import: u128) -> Alias {
    Alias {
        source,
        base: source,
        import,
        owned: true,
        pinned: false,
    }
}
fn fixture() -> Vec<u8> {
    record_with_aliases(
        Table {
            output: 0,
            rva: 0x2000,
            used: 1,
            capacity: 3,
        },
        [4, 5],
        127,
        &BTreeMap::from([(
            1,
            vec![Site {
                import: 17,
                source: 11,
                section: 3,
                offset: 0,
                bits: 64,
                rva: 0x1000,
                ordinal: 0,
            }],
        )]),
        &[
            Alias {
                source: 12,
                base: 11,
                import: 17,
                owned: true,
                pinned: false,
            },
            base(19, 23),
            base(11, 17),
        ],
    )
    .unwrap()
}
#[test]
fn source_spelling_and_terminal_iat_do_not_erase_base_provenance() {
    let bytes = fixture();
    let view = View::parse(&bytes).unwrap();
    let aliases = view.aliases();
    assert_eq!(
        aliases.rows().map(|alias| alias.source).collect::<Vec<_>>(),
        [11, 12, 19]
    );
    assert_eq!(
        aliases
            .for_base(11)
            .map(|alias| alias.source)
            .collect::<Vec<_>>(),
        [11, 12]
    );
    assert_eq!(
        aliases
            .for_base(19)
            .map(|alias| alias.source)
            .collect::<Vec<_>>(),
        [19]
    );
    assert!(aliases.get(17).is_none());
    assert!(aliases.for_base(999).next().is_none());
    assert_eq!(aliases.get(12).unwrap().base, 11);
    // A user alias straight to an IAT slot is absent: the full resolver
    // does not classify it as derived from an auto-imported bare name.
    assert!(aliases.get(13).is_none());
}
#[test]
fn real_definition_overrides_survive_rebinding_and_runtime_row_replacement() {
    let bytes = fixture();
    let view = View::parse(&bytes).unwrap();
    let mut aliases: Vec<_> = view.aliases().rows().collect();
    aliases[0].owned = false;
    let rebound = view.rebind(&aliases).unwrap();
    let view = View::parse(&rebound).unwrap();
    assert!(!view.aliases().get(11).unwrap().owned);
    assert!(view.aliases().get(12).unwrap().owned);
    assert_eq!(view.sites(1).unwrap()[0].source, 11);
    let replaced = view
        .replace(
            Table {
                used: 0,
                ..view.table
            },
            &BTreeMap::from([(1, vec![])]),
        )
        .unwrap();
    let view = View::parse(&replaced).unwrap();
    assert!(!view.aliases().get(11).unwrap().owned);
    assert_eq!(view.aliases().for_base(11).count(), 2);
    assert!(view.sites(1).unwrap().is_empty());
    let empty = view.rebind(&[]).unwrap();
    let view = View::parse(&empty).unwrap();
    assert_eq!(view.aliases().rows().count(), 0);
    assert_eq!(view.table.used, 0);
}
#[test]
fn unneeded_owner_payloads_are_not_decoded_to_update_a_generator() {
    let mut bytes = fixture();
    *bytes.last_mut().unwrap() ^= 1;
    let view = View::parse(&bytes).unwrap();
    assert!(view.sites(1).is_none());
    let rebound = view.rebind(&[base(7, 9)]).unwrap();
    let view = View::parse(&rebound).unwrap();
    assert_eq!(view.aliases().get(7), Some(base(7, 9)));
    assert!(view.sites(1).is_none());
}
#[test]
fn missing_bases_duplicates_and_conflicting_iat_provenance_are_rejected() {
    let view_bytes = fixture();
    let view = View::parse(&view_bytes).unwrap();
    assert!(
        view.rebind(&[Alias {
            source: 12,
            base: 11,
            import: 17,
            owned: true,
            pinned: false,
        }])
        .is_none()
    );
    assert!(view.rebind(&[base(11, 17), base(11, 17)]).is_none());
    assert!(
        view.rebind(&[
            base(11, 17),
            Alias {
                source: 12,
                base: 11,
                import: 23,
                owned: true,
                pinned: false,
            }
        ])
        .is_none()
    );
    let bytes = fixture();
    // Header96 + owner directory40, then three alias rows and three
    // reverse-index rows. Every metadata byte is bound by the header checksum.
    for at in 136..136 + 3 * 76 {
        let mut bad = bytes.clone();
        bad[at] ^= 1;
        assert!(
            View::parse(&bad).is_none(),
            "accepted alias metadata byte {at}"
        );
    }
}

#[test]
fn recomputed_checksums_cannot_hide_invalid_alias_groups_or_reverse_indexes() {
    fn rehash(bytes: &mut [u8]) {
        let mut proof = bytes[..72].to_vec();
        proof.extend_from_slice(&bytes[88..364]);
        let hash = twox_hash::XxHash3_128::oneshot(&proof).to_le_bytes();
        bytes[72..88].copy_from_slice(&hash);
    }
    let original = fixture();
    for (at, value) in [(136 + 16, 999u128), (136 + 56 + 32, 23)] {
        let mut bytes = original.clone();
        bytes[at..at + 16].copy_from_slice(&value.to_le_bytes());
        rehash(&mut bytes);
        assert!(View::parse(&bytes).is_none());
    }
    let mut invalid_flags = original.clone();
    invalid_flags[136 + 56 + 48..136 + 56 + 56].copy_from_slice(&4u64.to_le_bytes());
    rehash(&mut invalid_flags);
    assert!(View::parse(&invalid_flags).is_none());
    for (at, value) in [(136 + 3 * 56 + 16, 99u32), (136 + 3 * 56 + 20 + 16, 0)] {
        let mut bytes = original.clone();
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
        rehash(&mut bytes);
        assert!(View::parse(&bytes).is_none());
    }
}
