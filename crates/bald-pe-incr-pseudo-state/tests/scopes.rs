use bald_pe_incr_pseudo_state::{Table, View, record};
use std::collections::BTreeMap;

fn fixture() -> (Vec<u8>, Vec<u8>) {
    let bytes = record(
        Table {
            output: 0,
            rva: 0x2000,
            used: 0,
            capacity: 3,
        },
        [4, 5],
        127,
        &BTreeMap::new(),
    )
    .unwrap();
    let view = View::parse(&bytes).unwrap();
    let bytes = view
        .rebind_providers(&[], std::iter::once((17, b"__imp_value".as_slice())))
        .unwrap();
    let scopes =
        bald_pe_incr_pseudo_scopes::record(3, BTreeMap::from([(0, vec![11]), (2, vec![17])]))
            .unwrap();
    (
        View::parse(&bytes).unwrap().rebind_scopes(&scopes).unwrap(),
        scopes,
    )
}
#[test]
fn source_payload_checks_are_local_but_directory_corruption_invalidates_the_ledger() {
    let (bytes, scopes) = fixture();
    let at = bytes
        .windows(scopes.len())
        .position(|s| s == scopes)
        .unwrap();
    let prefix = bald_pe_incr_pseudo_scopes::View::parse(&scopes)
        .unwrap()
        .authenticated_len();
    let mut corrupt = bytes.clone();
    corrupt[at + prefix] ^= 1;
    let view = View::parse(&corrupt).unwrap();
    assert!(view.scopes().unwrap().owner(0).is_none());
    assert_eq!(view.scopes().unwrap().owner(2), Some(vec![17]));
    assert_eq!(view.provider_name(17), Some(b"__imp_value".as_slice()));
    let mut corrupt = bytes.clone();
    corrupt[at + 16] ^= 1;
    assert!(View::parse(&corrupt).is_none());
}
#[test]
fn table_regeneration_preserves_provider_spellings_and_exact_users() {
    let (bytes, _) = fixture();
    let view = View::parse(&bytes).unwrap();
    let mut table = view.table;
    table.rva = 0x3000;
    table.capacity = 5;
    let next = view.replace(table, &BTreeMap::new()).unwrap();
    let view = View::parse(&next).unwrap();
    assert_eq!(view.table, table);
    assert_eq!(view.provider_name(17), Some(b"__imp_value".as_slice()));
    assert_eq!(view.scopes().unwrap().users(17), Some(vec![2]));
    assert_eq!(view.scopes().unwrap().owner(0), Some(vec![11]));
}

#[test]
fn provider_metadata_has_no_sixteen_megabyte_graph_limit() {
    let bytes = record(
        Table {
            output: 0,
            rva: 0x2000,
            used: 0,
            capacity: 0,
        },
        [4, 5],
        127,
        &BTreeMap::new(),
    )
    .unwrap();
    let mut name = b"__imp_".to_vec();
    name.resize(16 * 1024 * 1024 + 1, b'x');
    let next = View::parse(&bytes)
        .unwrap()
        .rebind_providers(&[], std::iter::once((17, name.as_slice())))
        .unwrap();
    assert_eq!(
        View::parse(&next).unwrap().provider_name(17),
        Some(name.as_slice())
    );
}

#[test]
fn dormant_declarations_keep_conditional_ownership_separate_from_explicit_roots() {
    let (bytes, _) = fixture();
    let bytes = bald_pe_incr_pseudo_state::candidates::record(
        &bytes,
        std::iter::once((11, 17, b"__imp_value".as_slice())),
        std::iter::empty(),
        std::iter::empty(),
    )
    .unwrap();
    let bytes = bald_pe_incr_pseudo_state::candidates::declarations(
        &bytes,
        [(20, 11), (21, 20)].into_iter(),
    )
    .unwrap();
    let view = View::parse(&bytes).unwrap();
    let derived = view.aliases().get(20).unwrap();
    assert_eq!(
        (derived.base, derived.import, derived.owned, derived.pinned),
        (11, 17, false, false)
    );
    assert!(
        view.aliases().get(21).is_none(),
        "one-edge proofs must not silently flatten a declaration chain"
    );
    let bytes = bald_pe_incr_pseudo_state::candidates::record(
        &bytes,
        std::iter::empty(),
        std::iter::once(20),
        std::iter::once((17, b"__imp_value".as_slice())),
    )
    .unwrap();
    let view = View::parse(&bytes).unwrap();
    assert!(view.aliases().get(20).unwrap().pinned);
    assert!(!view.aliases().get(11).unwrap().pinned);
}
