use super::*;
use bald_cache_metadata_types::{BuildIdKind, OutputMetadataKind};

#[test]
fn warning_producers_share_order_and_preserve_repeated_messages() {
    let names = bald_input_name::NameHashContext::default();
    let session = CacheSession::new(
        PathBuf::from("cache"),
        PathBuf::from("output"),
        names.keys(),
        None,
        ArgumentIdentity::new(1, 1, 0),
        false,
    );
    let handles = CacheHandles::new(Some(&session));
    note_warning(handles.recorder(), "first");
    note_miss(handles.recorder(), Path::new("absent-library"));
    note_warning(handles.recorder(), "second");
    note_warning(handles.recorder(), "first");
    let mut misses = session.recording.misses.lock_ignoring_poison().clone();
    misses.sort_unstable();
    misses.dedup();
    let warnings: Vec<_> = misses
        .iter()
        .filter_map(|path| bald_input_cache_notes::replayed_warning(path))
        .collect();
    assert_eq!(warnings, ["first", "second", "first"]);
}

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

#[test]
fn worker_invariant_is_reported_at_the_join_boundary() {
    let names = bald_input_name::NameHashContext::default();
    let session = CacheSession::new(
        PathBuf::from("cache"),
        PathBuf::from("output"),
        names.keys(),
        None,
        ArgumentIdentity::new(1, 1, 0),
        false,
    );
    let handles = CacheHandles::new(Some(&session));
    record_build_id(
        handles.recorder(),
        BuildIdRecord::new(0x120, 20, BuildIdKind::Hash),
    );
    record_build_id(
        handles.recorder(),
        BuildIdRecord::new(0x220, 16, BuildIdKind::Hex),
    );
    assert_eq!(
        validate_recording(handles.commit()),
        Err(CacheInvariantError::DuplicateOutputMetadata(
            OutputMetadataKind::BuildId
        ))
    );
}

#[test]
fn code_root_is_published_once_and_transferred_to_teardown() {
    let names = bald_input_name::NameHashContext::default();
    let session = CacheSession::new(
        PathBuf::from("cache"),
        PathBuf::from("output"),
        names.keys(),
        None,
        ArgumentIdentity::new(1, 1, 0),
        true,
    );
    let handles = CacheHandles::new(Some(&session));
    handles.recorder().record_code_root([7; 16]);
    let (_, pending) = finish_recording(handles.commit(), Vec::new())
        .unwrap()
        .into_parts();
    assert_eq!(pending.code_root, [7; 16]);
    let session = CacheSession::new(
        PathBuf::from("cache"),
        PathBuf::from("output"),
        names.keys(),
        None,
        ArgumentIdentity::new(1, 1, 0),
        true,
    );
    let handles = CacheHandles::new(Some(&session));
    handles.recorder().record_code_root([7; 16]);
    handles.recorder().record_code_root([8; 16]);
    assert_eq!(
        validate_recording(handles.commit()),
        Err(CacheInvariantError::DuplicateCodeRoot)
    );
}
