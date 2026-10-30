use super::*;

#[test]
fn pending_records_reject_an_unknown_typed_id() {
    let mut pending = PendingRecords::default();
    let record = CacheRecordId::from_index(0).unwrap();
    assert!(matches!(
        pending.record_mut(record),
        Err(CacheInvariantError::UnknownRecord {
            index: 0,
            registered: 0
        })
    ));
}
