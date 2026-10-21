use bald_pe_incr_provider_facts::codec::{
    Binding, Definer, Owner, decode_definers, encode_definers,
};
#[test]
fn source_rows_reject_truncation_ambiguous_owners_and_trailing_data() {
    let owner = Owner {
        guard: 17,
        fixed: 19,
        alignments: Vec::new(),
        bindings: vec![
            Binding {
                key: 23,
                value: u32::MAX,
                ty: 32,
                kind: 1,
            },
            Binding {
                key: 29,
                value: 0,
                ty: 0,
                kind: 3,
            },
        ],
    };
    let encoded = owner.encode();
    assert_eq!(Owner::decode(&encoded), Some(owner.clone()));
    for end in 0..encoded.len() {
        assert!(Owner::decode(&encoded[..end]).is_none());
    }
    let mut trailing = encoded;
    trailing.push(0);
    assert!(Owner::decode(&trailing).is_none());
    let mut duplicate = owner;
    duplicate.bindings[1].key = duplicate.bindings[0].key;
    assert!(Owner::decode(&duplicate.encode()).is_none());
    let rows = vec![
        Definer {
            owner: 1,
            guard: 41,
            kind: 1,
            value: 0,
        },
        Definer {
            owner: 5,
            guard: 41,
            kind: 3,
            value: 128,
        },
    ];
    let bytes = encode_definers(&rows);
    assert_eq!(decode_definers(&bytes), Some(rows.clone()));
    for end in 0..bytes.len() {
        assert!(decode_definers(&bytes[..end]).is_none());
    }
    for malformed in [
        vec![rows[1], rows[0]],
        vec![rows[0], rows[0]],
        vec![Definer { kind: 4, ..rows[0] }],
    ] {
        assert!(decode_definers(&encode_definers(&malformed)).is_none());
    }
}
#[test]
fn alignment_owner_and_selection_rows_bound_and_authenticate_exact_contributors() {
    use bald_pe_incr_provider_facts::codec::{
        Aligner, Alignment, decode_selection, encode_selection,
    };
    let owner = Owner {
        guard: 7,
        fixed: 0,
        bindings: Vec::new(),
        alignments: vec![Alignment {
            key: 11,
            value: 1024,
        }],
    };
    assert_eq!(Owner::decode(&owner.encode()), Some(owner.clone()));
    for values in [
        vec![Alignment { key: 11, value: 3 }],
        vec![
            Alignment { key: 11, value: 16 },
            Alignment { key: 11, value: 32 },
        ],
    ] {
        let mut bad = owner.clone();
        bad.alignments = values;
        assert!(Owner::decode(&bad.encode()).is_none());
    }
    let aligners = [
        Aligner {
            owner: 1,
            guard: 43,
            value: 16,
        },
        Aligner {
            owner: 7,
            guard: 43,
            value: 1024,
        },
    ];
    let bytes = encode_selection(1024, &[], &aligners);
    let row = decode_selection(&bytes).unwrap();
    assert_eq!(row.aligners, aligners);
    for end in 0..bytes.len() {
        assert!(decode_selection(&bytes[..end]).is_none());
    }
    for bad in [
        vec![aligners[1], aligners[0]],
        vec![Aligner {
            owner: 1,
            guard: 43,
            value: 3,
        }],
    ] {
        assert!(decode_selection(&encode_selection(16, &[], &bad)).is_none());
    }
}
