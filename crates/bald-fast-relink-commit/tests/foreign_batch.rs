use bald_env::CacheMode;
use bald_fast_relink_commit::commit_foreign;
use bald_fast_relink_plan::{CacheUpdatePlan, ChangedInput, ForeignChanges};
use bald_input_cache_format::{CacheHeader, CacheOutputIdentity, load, seal_notes};
use bald_input_cache_io::stat_path;
use bald_input_cache_notes::{
    CacheNoteRecord, DecodedCacheNotes, cache_notes_encoded_len, encode_cache_notes,
};
use bald_input_cache_state::{CacheHandles, open_for_output};
use bald_input_name::NoteTime;
use bald_input_storage::LinkStorage;

#[test]
fn foreign_batches_seal_all_fields_before_committing_the_output_identity() {
    for invalid in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let output = dir.path().join("out");
        let cache = dir.path().join("cache");
        std::fs::write(&output, b"old").unwrap();
        let (md, original) = stat_path(&output).unwrap();
        let storage = LinkStorage::new();
        let names: Vec<_> = (0..64).map(|i| format!("part-{i}.o")).collect();
        let offset = CacheHeader::data_offset(0).unwrap();
        let len = cache_notes_encoded_len(
            names.iter(),
            std::iter::empty::<&str>(),
            std::iter::empty::<&str>(),
        )
        .unwrap();
        let mut bytes = vec![0; offset + len];
        CacheHeader {
            code_root: [0; 16],
            generation: [0x29; 16],
            entry_count: 0,
            args_hash: 1,
            rename_args_hash: 1,
            output: CacheOutputIdentity::of(&md, original),
            notes_offset: offset,
            notes_len: len,
            build_id_offset: 0,
            build_id_len: 0,
            build_id_kind: 0,
            incremental: false,
            recent_relink: false,
            size_relocations: false,
        }
        .encode_into(storage.name_hash().keys(), &mut bytes);
        encode_cache_notes(
            names.iter().map(|path| CacheNoteRecord {
                path,
                size: 3,
                time: NoteTime {
                    mtime_ns: 10,
                    stamp: 20,
                },
                content_hash: 30,
            }),
            std::iter::empty::<&str>(),
            std::iter::empty::<&str>(),
            &mut bytes[offset..],
        )
        .unwrap();
        seal_notes(&mut bytes).unwrap();
        let mut decoded = DecodedCacheNotes::decode(&bytes[offset..], offset).unwrap();
        let files = names
            .iter()
            .enumerate()
            .map(|(i, path)| {
                let note = decoded.cursor.next_note().unwrap();
                ChangedInput {
                    path: path.clone(),
                    cache_path: path.clone(),
                    data: b"new bytes",
                    read_time: None,
                    content_hash: 100 + i as u64,
                    verified_time: Some(NoteTime {
                        mtime_ns: 40,
                        stamp: 50,
                    }),
                    note_size_off: note.size_field_offset,
                    note_mtime_off: note.mtime_field_offset,
                    note_chash_off: if invalid && i == 63 {
                        bytes.len() + 8
                    } else {
                        note.content_hash_field_offset
                    },
                }
            })
            .collect();
        std::fs::write(&cache, &bytes).unwrap();
        let session = open_for_output(
            &storage,
            &CacheMode::Path(cache.clone()),
            &output,
            1,
            1,
            0,
            false,
        )
        .unwrap();
        let handles = CacheHandles::new(Some(&session));
        assert!(handles.commit().read().loaded().is_some());
        std::fs::write(&output, b"new output bytes").unwrap();
        commit_foreign(
            handles.commit(),
            &ForeignChanges {
                cache: CacheUpdatePlan::default(),
                files,
            },
            &[],
        );
        let next_storage = LinkStorage::new();
        let loaded = load(&next_storage, &cache);
        if invalid {
            assert!(loaded.is_none_or(|loaded| loaded.output().identity() == original));
            continue;
        }
        let loaded = loaded.unwrap();
        assert_eq!(loaded.output().identity(), stat_path(&output).unwrap().1);
        let mut notes = DecodedCacheNotes::decode(loaded.notes, loaded.notes_off).unwrap();
        for i in 0..64 {
            let note = notes.cursor.next_note().unwrap();
            assert_eq!(
                (note.size, note.mtime_ns, note.stamp, note.content_hash),
                (9, 40, 50, 100 + i)
            );
        }
    }
}
