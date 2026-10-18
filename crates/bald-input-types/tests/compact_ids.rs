#![cfg(target_pointer_width = "64")]
use bald_input_types::{CacheRecordId, SectionNameLength};

#[test]
fn cache_record_id_preserves_index_and_option_niche() {
    let id = CacheRecordId::from_index(37).unwrap();
    assert_eq!(id.index(), 37);
    assert_eq!(std::mem::size_of::<Option<CacheRecordId>>(), 4);
    assert!(CacheRecordId::from_index(u32::MAX as usize).is_none());
}

#[test]
fn compact_section_name_lengths_reject_the_reserved_boundary() {
    assert_eq!(SectionNameLength::from_validated_length(17).get(), Some(17));
    let longest = u32::MAX as usize - 1;
    assert_eq!(
        SectionNameLength::from_validated_length(longest).get(),
        Some(longest)
    );
    assert_eq!(SectionNameLength::LAZY.get(), None);
    // The constructor requires a previously validated table length.
    #[cfg(debug_assertions)]
    assert!(
        std::panic::catch_unwind(|| {
            SectionNameLength::from_validated_length(u32::MAX as usize)
        })
        .is_err()
    );
}
