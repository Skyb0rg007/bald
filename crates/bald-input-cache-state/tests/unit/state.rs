use super::*;
use bald_cache_metadata_types::BuildIdKind;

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
fn output_symbol_tables_represent_each_table_independently() {
    let output = OutputMetadata::default();
    let finished = AtomicBool::new(false);
    output.record_dynsym(&finished, 0x2400).unwrap();
    assert_eq!(
        output.snapshot().symbol_tables(),
        OutputSymbolTables {
            symtab_offset: None,
            dynsym_offset: Some(0x2400),
        }
    );

    output.record_symtab(&finished, 0x4800).unwrap();
    assert_eq!(
        output.snapshot().symbol_tables(),
        OutputSymbolTables {
            symtab_offset: Some(0x4800),
            dynsym_offset: Some(0x2400),
        }
    );
}

#[test]
fn build_id_is_absent_until_published_as_one_record() {
    let output = OutputMetadata::default();
    let finished = AtomicBool::new(false);
    assert_eq!(output.snapshot().build_id(), None);
    let record = BuildIdRecord::new(0x120, 20, BuildIdKind::Hash);
    output.record_build_id(&finished, record).unwrap();
    assert_eq!(output.snapshot().build_id(), Some(record));
}

#[test]
fn output_metadata_rejects_a_second_publication() {
    let output = OutputMetadata::default();
    let finished = AtomicBool::new(false);
    output
        .record_build_id(&finished, BuildIdRecord::new(0x120, 20, BuildIdKind::Hash))
        .unwrap();
    assert_eq!(
        output.record_build_id(&finished, BuildIdRecord::new(0x220, 16, BuildIdKind::Hex),),
        Err(CacheInvariantError::DuplicateOutputMetadata(
            OutputMetadataKind::BuildId
        ))
    );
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
fn output_metadata_rejects_recording_after_finish() {
    let output = OutputMetadata::default();
    let finished = AtomicBool::new(true);
    assert_eq!(
        output.record_symtab(&finished, 0x4800),
        Err(CacheInvariantError::RecordingAlreadyFinished)
    );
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
fn full_recording_generation_is_shared_and_disabled_recordings_do_not_mint_one() {
    assert_eq!(CacheRecorder::disabled().next_generation(), [0; 16]);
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
    let generation = handles.recorder().next_generation();
    assert_ne!(generation, [0; 16]);
    assert_eq!(generation, handles.recorder().next_generation());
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
