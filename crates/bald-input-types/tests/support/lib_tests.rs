use super::{CacheRecordId, SectionNameLength};

#[test]
fn cache_record_id_preserves_index_and_option_niche() {
    let id = CacheRecordId::from_index(37).unwrap();
    assert_eq!(id.index(), 37);
    assert_eq!(std::mem::size_of::<Option<CacheRecordId>>(), 4);
    assert!(CacheRecordId::from_index(u32::MAX as usize).is_none());
}

#[test]
fn compact_section_name_lengths_reject_the_reserved_boundary() {
    assert_eq!(
        SectionNameLength::try_known(17).and_then(|len| len.get()),
        Some(17)
    );
    assert!(SectionNameLength::try_known(u32::MAX as usize).is_none());
}
