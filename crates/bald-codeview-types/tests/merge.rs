use bald_codeview_types::{FIRST, Index, Space, Table, merge_records_seeded, parse_record};

#[test]
fn cycle_fallback_finishes_active_ancestors_and_reuses_seeded_dependencies() {
    // A seeded leaf, an ancestor of the 2 <-> 3 cycle, and a later
    // duplicate of that ancestor. The two ancestors must deduplicate.
    let raw = [0x74, FIRST + 2, FIRST + 3, FIRST + 2, FIRST + 2].map(|dependency| {
        let mut record = vec![14, 0, 1, 0x12, 2, 0, 0, 0];
        record.extend_from_slice(&FIRST.to_le_bytes());
        record.extend_from_slice(&dependency.to_le_bytes());
        record
    });
    let mut refs = Vec::new();
    let records: Vec<_> = raw.iter().map(|r| parse_record(r, &mut refs).unwrap()).collect();
    let mut table = Table::default();
    let prefix = Index { space: Space::Type, value: table.insert(&raw[0]).unwrap() };
    let map = merge_records_seeded(&records, &refs, None, &mut table, &mut Table::default(), &[prefix]).unwrap();
    assert_eq!(
        map.iter().map(|index| index.value).collect::<Vec<_>>(),
        [FIRST, FIRST + 3, FIRST + 1, FIRST + 2, FIRST + 3]
    );
}
