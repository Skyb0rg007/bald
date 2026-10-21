use bald_pe_incr_model::Resolved;
use bald_pe_incr_ordered_state::symbol_key;
use bald_pe_incr_pseudo_patch::{Miss, Plan, Update, prepare};
use bald_pe_incr_pseudo_state::{Site, Table, View, record};
use std::collections::BTreeMap;
fn site(source: u128, rva: u32, bits: u32) -> Site {
    Site {
        import: 71,
        source,
        section: 17,
        offset: 8,
        bits,
        rva,
        ordinal: 1,
    }
}
fn table(used: u32, capacity: u32) -> Table {
    Table {
        output: 2,
        rva: 0x3000,
        used,
        capacity,
    }
}
fn ledger(table: Table, owned: u8, rows: &BTreeMap<u32, Vec<Site>>) -> Vec<u8> {
    record(
        table,
        [
            symbol_key(b"__RUNTIME_PSEUDO_RELOC_LIST__"),
            symbol_key(b"__RUNTIME_PSEUDO_RELOC_LIST_END__"),
        ],
        owned,
        rows,
    )
    .unwrap()
}
fn into_plan(update: Update) -> Plan {
    match update {
        Update::Replace(plan) => plan,
        Update::Unchanged => panic!("expected a transaction"),
    }
}
#[test]
fn body_edits_do_not_allocate_or_decode_unrelated_source_payloads() {
    let rows = BTreeMap::from([
        (0, vec![site(1, 0x1018, 64)]),
        (3, vec![site(2, 0x1028, 32)]),
    ]);
    let mut bytes = ledger(table(2, 9), 127, &rows);
    // Corrupt only the last owner's payload, leaving its directory proof
    // untouched. An unchanged owner does not depend on those source facts.
    *bytes.last_mut().unwrap() ^= 1;
    let view = View::parse(&bytes).unwrap();
    assert!(view.sites(3).is_none());
    let update = prepare(
        view,
        &BTreeMap::from([(0, rows[&0].clone())]),
        false,
        |_| panic!("body edit allocated table space"),
        |_| panic!("body edit read IAT bindings"),
    )
    .unwrap();
    assert!(matches!(update, Update::Unchanged));
    assert!(matches!(
        prepare(
            view,
            &BTreeMap::from([(0, vec![])]),
            false,
            |_| None,
            |_| Some(0x4000)
        ),
        Err(Miss::Ledger)
    ));
}
#[test]
fn retiring_replacing_and_adding_owners_preserves_runtime_source_order() {
    let rows = BTreeMap::from([
        (0, vec![site(1, 0x1018, 64)]),
        (3, vec![site(2, 0x1028, 32)]),
    ]);
    let bytes = ledger(table(2, 9), 127, &rows);
    let replacements = BTreeMap::from([
        (0, vec![]),
        (1, vec![site(4, 0x1040, 64), site(4, 0x1040, 64)]),
    ]);
    let plan = into_plan(
        prepare(
            View::parse(&bytes).unwrap(),
            &replacements,
            false,
            |_| panic!("existing capacity is sufficient"),
            |key| {
                assert_eq!(key, 71);
                Some(0x5000)
            },
        )
        .unwrap(),
    );
    assert_eq!(plan.table, table(3, 9));
    assert!(plan.clear.is_none());
    let words: Vec<_> = plan
        .bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|word| u32::from_le_bytes(*word))
        .collect();
    assert_eq!(
        words,
        [
            0, 0, 1, 0x5000, 0x1040, 64, 0x5000, 0x1040, 64, 0x5000, 0x1028, 32
        ]
    );
    let view = View::parse(&plan.ledger).unwrap();
    assert_eq!(view.owners().collect::<Vec<_>>(), [1, 3]);
    assert!(view.sites(0).unwrap().is_empty());
}
#[test]
fn growing_and_shrinking_update_live_bounds_and_retire_only_written_bytes() {
    let bytes = ledger(
        table(1, 1),
        127,
        &BTreeMap::from([(0, vec![site(1, 0x1018, 64)])]),
    );
    let replacements = BTreeMap::from([(0, vec![site(1, 0x1018, 64), site(2, 0x1020, 32)])]);
    let allocated = Table {
        output: 4,
        rva: 0x6000,
        used: 2,
        capacity: 7,
    };
    let plan = into_plan(
        prepare(
            View::parse(&bytes).unwrap(),
            &replacements,
            false,
            |used| {
                assert_eq!(used, 2);
                Some(allocated)
            },
            |_| Some(0x5000),
        )
        .unwrap(),
    );
    assert_eq!(plan.clear, Some(0x3000..0x3018));
    let bindings: BTreeMap<_, _> = plan.bindings(false).into_iter().collect();
    assert_eq!(bindings.len(), 7);
    assert_eq!(
        bindings[&symbol_key(b"__RUNTIME_PSEUDO_RELOC_LIST__")],
        Resolved::Defined {
            rva: 0x6000,
            out: 4
        }
    );
    assert_eq!(
        bindings[&symbol_key(b"__rt_psrelocs_end")],
        Resolved::Defined {
            rva: 0x6024,
            out: 4
        }
    );
    assert_eq!(
        bindings[&symbol_key(b"__rt_psrelocs_size")],
        Resolved::Absolute(36)
    );
    let cleared = into_plan(
        prepare(
            View::parse(&plan.ledger).unwrap(),
            &BTreeMap::from([(0, vec![])]),
            false,
            |_| panic!("empty table can reuse its header"),
            |_| None,
        )
        .unwrap(),
    );
    assert_eq!(cleared.clear, Some(0x600c..0x6024));
    assert_eq!(
        cleared.bytes,
        [0u32, 0, 1]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect::<Vec<_>>()
    );
    assert_eq!(cleared.table.capacity, 7);
    let bounds: BTreeMap<_, _> = cleared.bindings(false).into_iter().collect();
    assert_eq!(
        bounds[&symbol_key(b"__rt_psrelocs_size")],
        Resolved::Absolute(12)
    );
}
#[test]
fn changed_iat_locations_rewrite_runtime_words_without_new_source_rows() {
    let bytes = ledger(
        table(1, 5),
        15,
        &BTreeMap::from([(0, vec![site(1, 0x1018, 64)])]),
    );
    let plan = into_plan(
        prepare(
            View::parse(&bytes).unwrap(),
            &BTreeMap::new(),
            true,
            |_| None,
            |_| Some(0x8000),
        )
        .unwrap(),
    );
    assert_eq!(plan.ledger, bytes);
    assert_eq!(plan.bindings(false).len(), 4);
    assert_eq!(
        u32::from_le_bytes(plan.bytes[12..16].try_into().unwrap()),
        0x8000
    );
    assert!(plan.clear.is_none());
}
#[test]
fn invalid_capacity_overlap_import_and_source_owner_decline_before_publication() {
    let bytes = ledger(
        table(1, 1),
        127,
        &BTreeMap::from([(0, vec![site(1, 0x1018, 64)])]),
    );
    let view = View::parse(&bytes).unwrap();
    let replacements = BTreeMap::from([(0, vec![site(1, 0x1018, 64), site(2, 0x1020, 32)])]);
    assert!(matches!(
        prepare(view, &replacements, false, |_| None, |_| Some(7)),
        Err(Miss::Capacity)
    ));
    assert!(matches!(
        prepare(
            view,
            &replacements,
            false,
            |_| Some(table(1, 4)),
            |_| Some(7)
        ),
        Err(Miss::Allocation)
    ));
    assert!(matches!(
        prepare(
            view,
            &replacements,
            false,
            |_| Some(Table {
                rva: 0x3010,
                ..table(2, 2)
            }),
            |_| Some(7)
        ),
        Err(Miss::Allocation)
    ));
    assert!(matches!(
        prepare(view, &BTreeMap::new(), true, |_| None, |_| None),
        Err(Miss::Import)
    ));
    assert!(matches!(
        prepare(
            view,
            &BTreeMap::from([(u32::MAX, vec![])]),
            false,
            |_| None,
            |_| None
        ),
        Err(Miss::Ledger)
    ));
}
