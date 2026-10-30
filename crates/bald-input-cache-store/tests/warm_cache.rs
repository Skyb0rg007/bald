//! Full links recording the warm-relink cache, and what later links read
//! back from it.

use bald_env::CacheMode;
use bald_input_cache_format::Key;
use bald_input_cache_notes::DecodedCacheNotes;
use bald_input_cache_state::{
    CacheHandles, args_identity, finish_recording, note_input, open_for_output, veto_null,
};
use bald_input_cache_store::{
    ParsedFileRecord, disown_output_best_effort, finalize_output_best_effort, persist_best_effort,
    record,
};
use bald_input_name::NoteTime;
use bald_input_storage::LinkStorage;
use std::path::PathBuf;

/// The parse record of an input read with `stamp`.
fn parsed(stamp: u32, hit: bool) -> ParsedFileRecord<'static> {
    let key = Key {
        path: "input.o",
        racy: stamp == 0,
        mtime_ns: 5,
        stamp,
    };
    ParsedFileRecord {
        key,
        data: b"input",
        nsyms: 0,
        first_global: 0,
        strtab_len: 0,
        symtab_hash: 9,
        meta: &[],
        sig: &[],
        seclens: &[],
        hit,
    }
}

/// An output, its cache in a directory of its own, and links of it.
struct Links(PathBuf);

impl Links {
    fn new(name: &str) -> Self {
        let directory = std::env::temp_dir().join(format!("bald-{name}-{}", std::process::id()));
        std::fs::create_dir_all(directory.join("cache")).unwrap();
        std::fs::write(directory.join("out"), b"output").unwrap();
        Self(directory)
    }

    fn link<T>(&self, run: impl FnOnce(CacheHandles<'_>) -> T) -> T {
        let storage = LinkStorage::new();
        let mode = CacheMode::Path(self.0.join("cache/out.bald-cache"));
        let session = open_for_output(&storage, &mode, &self.0.join("out"), 7, 8, 0, false);
        run(CacheHandles::new(session.as_ref()))
    }

    fn argument_hash(&self) -> u64 {
        self.link(|handles| {
            let hash = args_identity(handles.recorder().read())
                .unwrap()
                .args_hash();
            assert_ne!(hash, 0);
            hash
        })
    }

    /// A full link that read `lib.a` at `mtime_ns` and parsed `object`.
    fn full(&self, mtime_ns: u64, object: Option<ParsedFileRecord<'static>>, veto: bool) {
        self.link(|handles| {
            let time = NoteTime { mtime_ns, stamp: 1 };
            note_input(handles.recorder(), "lib.a", b"!<arch>\n", time, false, None);
            if let Some(object) = object {
                record(handles.recorder(), &object).unwrap();
            }
            if veto {
                veto_null(handles.recorder());
            }
            let finalized = finish_recording(handles.commit(), Vec::new()).unwrap();
            persist_best_effort(finalized, true);
            finalize_output_best_effort(handles.commit());
        });
    }

    /// The stored arguments hash and `lib.a`'s stored mtime.
    fn stored(&self) -> (u64, u64) {
        self.link(|handles| {
            let loaded = handles.recorder().read().loaded().unwrap();
            let notes = DecodedCacheNotes::decode(loaded.notes, loaded.notes_off).unwrap();
            (
                loaded.args_hash,
                { notes.cursor }.next_note().unwrap().mtime_ns,
            )
        })
    }
}

impl Drop for Links {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn a_cache_never_vouches_for_inputs_a_full_link_read_differently() {
    let links = Links::new("cache-notes");
    links.full(10, Some(parsed(3, false)), false);
    assert_eq!(links.stored(), (links.argument_hash(), 10));
    // Only the archive moved: the object's parse tables hit. Kept, the
    // old note would prove a later link reading the old archive again
    // reusable, though the output is built from the new one.
    links.full(20, Some(parsed(3, true)), false);
    assert_eq!(links.stored(), (links.argument_hash(), 20));
    // A vetoed link with nothing worth storing.
    links.full(30, None, true);
    assert_eq!(links.stored().0, 0);
    // The former predictable temporary name may be an unrelated directory.
    // Exclusive scratch creation must leave it alone and record fresh notes.
    links.full(20, Some(parsed(3, true)), false);
    assert_eq!(links.stored(), (links.argument_hash(), 20));
    let temporary = links
        .0
        .join(format!("cache/out.bald-cache.tmp.{}", std::process::id()));
    std::fs::create_dir(&temporary).unwrap();
    links.full(40, Some(parsed(3, true)), false);
    std::fs::remove_dir(&temporary).unwrap();
    assert_eq!(links.stored(), (links.argument_hash(), 40));
}

/// A link whose recording cannot be finished stores no rewrite either: the
/// old cache must not take its output, which the finalization after it
/// would stamp in. The callers disown it, as a failed rewrite is disowned.
#[test]
fn a_cache_never_vouches_for_an_output_whose_recording_failed() {
    let links = Links::new("cache-unfinished");
    links.full(10, Some(parsed(3, false)), false);
    assert_eq!(links.stored(), (links.argument_hash(), 10));
    links.link(|handles| {
        let time = NoteTime {
            mtime_ns: 20,
            stamp: 1,
        };
        note_input(handles.recorder(), "lib.a", b"!<arch>\n", time, false, None);
        // Finished once already: finishing again is the invariant failure.
        drop(finish_recording(handles.commit(), Vec::new()).unwrap());
        assert!(finish_recording(handles.commit(), Vec::new()).is_err());
        disown_output_best_effort(handles.commit());
        finalize_output_best_effort(handles.commit());
    });
    assert_eq!(links.stored().0, 0);
}

/// An omitted digest is valid for old large inputs, but never for a fresh
/// input whose timestamp cannot prove that a later read sees the same bytes.
#[test]
fn racy_large_inputs_always_record_a_content_digest() {
    for racy in [false, true] {
        let links = Links::new(if racy {
            "racy-large-note"
        } else {
            "settled-large-note"
        });
        static DATA: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
        let data = DATA.get_or_init(|| vec![42; (4 << 20) + 1]);
        links.link(|handles| {
            note_input(
                handles.recorder(),
                "large.o",
                data,
                NoteTime {
                    mtime_ns: 10,
                    stamp: 1,
                },
                racy,
                None,
            );
            let finalized = finish_recording(handles.commit(), Vec::new()).unwrap();
            persist_best_effort(finalized, true);
            finalize_output_best_effort(handles.commit());
        });
        links.link(|handles| {
            let loaded = handles.recorder().read().loaded().unwrap();
            let mut notes = DecodedCacheNotes::decode(loaded.notes, loaded.notes_off).unwrap();
            let note = notes.cursor.next_note().unwrap();
            assert_eq!(note.content_hash != 0, racy);
        });
    }
}

#[test]
fn teardown_hashes_the_rooted_source_instead_of_its_host_shadow() {
    let links = Links::new("rooted-cache-notes");
    let root = links.0.join("root");
    let logical = links.0.join("input.o");
    // This host file must not decide whether the rooted input is stable.
    std::fs::write(&logical, b"different host contents").unwrap();
    let actual = bald_chroot::resolve(Some(&root), &logical).into_owned();
    std::fs::create_dir_all(actual.parent().unwrap()).unwrap();
    let contents = b"rooted input";
    std::fs::write(&actual, contents).unwrap();
    let time = bald_input_name::note_time(&std::fs::metadata(&actual).unwrap());
    let storage = LinkStorage::new();
    let output = links.0.join("out");
    let mode = CacheMode::Path(links.0.join("cache/out.bald-cache"));
    let session = open_for_output(&storage, &mode, &output, 7, 8, 0, false)
        .map(|session| session.with_chroot(Some(&root)));
    let handles = CacheHandles::new(session.as_ref());
    note_input(
        handles.recorder(),
        logical.to_str().unwrap(),
        contents,
        time,
        false,
        None,
    );
    let finalized = finish_recording(handles.commit(), Vec::new()).unwrap();
    persist_best_effort(finalized, true);
    finalize_output_best_effort(handles.commit());
    links.link(|handles| {
        let loaded = handles.recorder().read().loaded().unwrap();
        let notes = DecodedCacheNotes::decode(loaded.notes, loaded.notes_off).unwrap();
        let stored = { notes.cursor }.next_note().unwrap();
        assert_eq!(
            stored.content_hash,
            bald_input_fingerprint::probe_hash(contents)
        );
        assert_eq!(stored.size, contents.len() as u64);
    });
}

#[test]
fn a_racy_parse_key_never_hits_even_an_identical_racy_entry() {
    let links = Links::new("racy-parse-key");
    links.full(10, Some(parsed(0, false)), false);
    links.link(|handles| {
        assert!(handles.recorder().read().loaded().is_some());
        assert!(
            bald_input_cache_store::lookup(
                handles.recorder().read(),
                parsed(0, false).key,
                5,
                0,
                0,
                (0, std::iter::empty()),
                9,
            )
            .is_none()
        );
    });
    // A settled input's same metadata still hits: zero is the refusal reason.
    links.full(20, Some(parsed(3, false)), false);
    links.link(|handles| {
        assert!(
            bald_input_cache_store::lookup(
                handles.recorder().read(),
                parsed(3, false).key,
                5,
                0,
                0,
                (0, std::iter::empty()),
                9,
            )
            .is_some()
        );
    });
}

#[test]
fn racy_mapped_inputs_keep_the_digest_of_the_foreground_read() {
    use std::io::{Seek, SeekFrom, Write};
    let links = Links::new("racy-mapped-note");
    let path = links.0.join("input.o");
    let old = vec![42; 65536];
    std::fs::write(&path, &old).unwrap();
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    // SAFETY: the file remains the same size and mapped through persistence.
    let mapped = Box::leak(Box::new(unsafe { memmap2::Mmap::map(&file).unwrap() }));
    links.link(|handles| {
        let time = bald_input_name::note_time(&file.metadata().unwrap());
        note_input(
            handles.recorder(),
            path.to_str().unwrap(),
            &*mapped,
            time,
            true,
            None,
        );
        let mut writer = &file;
        writer.seek(SeekFrom::Start(0)).unwrap();
        writer.write_all(&vec![99; old.len()]).unwrap();
        assert_ne!(&mapped[..], old);
        let finalized = finish_recording(handles.commit(), Vec::new()).unwrap();
        persist_best_effort(finalized, false);
    });
    links.link(|handles| {
        let loaded = handles.recorder().read().loaded().unwrap();
        let notes = DecodedCacheNotes::decode(loaded.notes, loaded.notes_off).unwrap();
        let stored = { notes.cursor }.next_note().unwrap();
        assert_eq!(
            stored.content_hash,
            bald_input_fingerprint::probe_hash(&old)
        );
        assert_ne!(
            stored.content_hash,
            bald_input_fingerprint::probe_hash(mapped)
        );
    });
}

#[cfg(unix)]
#[test]
fn immutable_reads_keep_original_hashes_and_mutable_reads_reject_later_generations() {
    use std::os::unix::fs::FileExt as _;
    for stable in [false, true] {
        for racy in [false, true] {
            let links = Links::new(&format!("owned-note-{stable}-{racy}"));
            let input = links.0.join("input.o");
            let original = vec![7; 32];
            std::fs::write(&input, &original).unwrap();
            let file = std::fs::File::options()
                .read(true)
                .write(true)
                .open(&input)
                .unwrap();
            let metadata = file.metadata().unwrap();
            // SAFETY: the file stays open and is never truncated.
            let mapped = unsafe { memmap2::Mmap::map(&file).unwrap() };
            {
                let storage = LinkStorage::new();
                let mode = CacheMode::Path(links.0.join("cache/out.bald-cache"));
                let session =
                    open_for_output(&storage, &mode, &links.0.join("out"), 7, 8, 0, false);
                let handles = CacheHandles::new(session.as_ref());
                let private = storage.retain(original.clone());
                let mapped = storage.retain(mapped);
                let source = bald_input_note::Bytes::new(
                    if stable {
                        private.as_slice()
                    } else {
                        mapped.as_ref()
                    },
                    stable,
                );
                bald_input_cache_state::note_input_with_size(
                    handles.recorder(),
                    input.to_str().unwrap(),
                    source,
                    32,
                    bald_input_name::note_time(&metadata),
                    racy,
                    None,
                );
                let notes = handles.recorder().read().recorded_inputs();
                assert_eq!(notes[0].content_hash.is_some(), racy && !stable);
                file.write_all_at(&[9; 32], 0).unwrap();
                file.set_modified(metadata.modified().unwrap() + std::time::Duration::from_secs(1))
                    .unwrap();
                let finalized = finish_recording(handles.commit(), Vec::new()).unwrap();
                persist_best_effort(finalized, true);
                finalize_output_best_effort(handles.commit());
            }
            links.link(|handles| {
                let loaded = handles.recorder().read().loaded().unwrap();
                let mut notes = DecodedCacheNotes::decode(loaded.notes, loaded.notes_off)
                    .unwrap()
                    .cursor;
                let note = notes.next_note().unwrap();
                let expected = if stable || racy {
                    bald_input_fingerprint::probe_hash(&original)
                } else {
                    0
                };
                assert_eq!(note.content_hash, expected);
                assert!(
                    !matches!(
                        bald_fast_relink_cache::foreign_relink(
                            handles.recorder().read(),
                            &Vec::new,
                            None
                        ),
                        bald_fast_relink_plan::ForeignVerdict::Null(_)
                    ),
                    "later bytes cannot null-link the old output"
                );
            });
        }
    }
}

#[cfg(unix)]
#[test]
fn table_checks_bind_the_keys_installed_in_this_link() {
    use std::os::unix::fs::FileExt as _;
    let links = Links::new("installed-keys");
    links.full(20, Some(parsed(3, false)), false);
    let old_seed = links.link(|handles| {
        let loaded = handles.recorder().read().loaded().unwrap();
        let entry = loaded.index.get(b"input.o".as_slice()).unwrap();
        assert!(entry.tables_intact(loaded.key_check));
        let path = links.0.join("cache/out.bald-cache");
        let bytes = std::fs::read(&path).unwrap();
        let at = bald_input_cache_format::CacheHeader::data_offset(0).unwrap()
            - bald_input_name::NH_KEY_WORDS * 8;
        let file = std::fs::File::options().write(true).open(path).unwrap();
        file.write_all_at(&[bytes[at] ^ 1], at as u64).unwrap();
        // A concurrent cache-key rewrite cannot change this link's installed
        // key generation. Its derived tables still match that private copy.
        assert!(entry.tables_intact(loaded.key_check));
        loaded.key_check
    });
    links.link(|handles| {
        let loaded = handles.recorder().read().loaded().unwrap();
        assert_ne!(loaded.key_check, old_seed);
        assert!(
            !loaded
                .index
                .get(b"input.o".as_slice())
                .unwrap()
                .tables_intact(loaded.key_check)
        );
    });
}

#[test]
fn private_reads_do_not_inherit_a_digest_from_before_the_read() {
    let links = Links::new("private-retained-race");
    let input = links.0.join("large.o");
    let original = vec![7; 2 << 20];
    let private = vec![9; original.len()];
    std::fs::write(&input, &original).unwrap();
    let metadata = std::fs::metadata(&input).unwrap();
    let time = bald_input_name::note_time(&metadata);
    for (generation, bytes) in [&original, &private].into_iter().enumerate() {
        if generation == 1 {
            std::fs::write(&input, bytes).unwrap();
            std::fs::File::options()
                .write(true)
                .open(&input)
                .unwrap()
                .set_modified(metadata.modified().unwrap() + std::time::Duration::from_secs(1))
                .unwrap();
        }
        let storage = LinkStorage::new();
        let bytes = storage.retain(bytes.clone());
        let mode = CacheMode::Path(links.0.join("cache/out.bald-cache"));
        let session = open_for_output(&storage, &mode, &links.0.join("out"), 7, 8, 0, false);
        let handles = CacheHandles::new(session.as_ref());
        // The second read captures metadata before the file changes, then
        // copies the new bytes. Private ownership does not validate an old hash.
        bald_input_cache_state::note_input_with_size(
            handles.recorder(),
            input.to_str().unwrap(),
            bald_input_note::Bytes::Stable(bytes),
            bytes.len() as u64,
            time,
            false,
            (generation == 0).then(|| bald_input_fingerprint::probe_hash(bytes)),
        );
        record(handles.recorder(), &parsed(3 + generation as u32, false)).unwrap();
        let finalized = finish_recording(handles.commit(), Vec::new()).unwrap();
        persist_best_effort(finalized, false);
        finalize_output_best_effort(handles.commit());
    }
    links.link(|handles| {
        let loaded = handles.recorder().read().loaded().unwrap();
        let mut notes = DecodedCacheNotes::decode(loaded.notes, loaded.notes_off)
            .unwrap()
            .cursor;
        let note = notes.next_note().unwrap();
        assert_eq!(
            note.content_hash,
            bald_input_fingerprint::probe_hash(&private)
        );
    });
    std::fs::write(&input, &original).unwrap();
    std::fs::File::options()
        .write(true)
        .open(&input)
        .unwrap()
        .set_modified(metadata.modified().unwrap() + std::time::Duration::from_secs(2))
        .unwrap();
    links.link(|handles| {
        assert!(!matches!(
            bald_fast_relink_cache::foreign_relink(handles.recorder().read(), &Vec::new, None),
            bald_fast_relink_plan::ForeignVerdict::Null(_)
        ));
    });
}

#[test]
fn explicit_disown_requires_the_loaded_file_and_clears_both_keys() {
    let links = Links::new("cache-explicit-disown");
    links.full(10, Some(parsed(3, false)), false);
    links.link(|handles| {
        bald_input_cache_store::disown_output(handles.commit()).unwrap();
    });
    links.link(|handles| {
        let loaded = handles.recorder().read().loaded().unwrap();
        assert_eq!((loaded.args_hash, loaded.rename_args_hash), (0, 0));
    });
    links.full(20, Some(parsed(3, false)), false);
    links.link(|handles| {
        let path = handles.commit().cache_path().unwrap();
        let moved = path.with_extension("aside");
        std::fs::rename(path, &moved).unwrap();
        std::fs::write(path, b"replacement must not be overwritten").unwrap();
        assert!(bald_input_cache_store::disown_output(handles.commit()).is_err());
        assert_eq!(
            std::fs::read(path).unwrap(),
            b"replacement must not be overwritten"
        );
        std::fs::remove_file(path).unwrap();
        std::fs::rename(moved, path).unwrap();
    });
    assert_eq!(links.stored().0, links.argument_hash());
}

#[test]
fn declined_compact_proof_publishes_a_complete_primary_binding_once() {
    use bald_cache_session_config::Recovery;
    let dir = tempfile::tempdir().unwrap();
    let primary = dir.path().join("cache");
    let compact = dir.path().join("cache.null");
    let out = dir.path().join("out");
    let input = dir.path().join("input.o");
    std::fs::write(&out, b"output").unwrap();
    std::fs::write(&input, b"input").unwrap();
    std::fs::write(&compact, b"leave this prospective record alone").unwrap();
    let storage = LinkStorage::new();
    let session = open_for_output(
        &storage,
        &CacheMode::Path(primary.clone()),
        &out,
        7,
        8,
        0,
        true,
    )
    .unwrap();
    let arguments = session.arguments();
    drop(session);
    let session = open_for_output(
        &storage,
        &CacheMode::Path(compact.clone()),
        &out,
        arguments.args_hash(),
        1,
        0,
        true,
    )
    .unwrap()
    .with_recovery(Recovery {
        path: primary.clone(),
        arguments,
        work: 8192,
        lazy: false,
    });
    let handles = CacheHandles::new(Some(&session));
    assert_eq!(handles.commit().cache_path(), Some(compact.as_path()));
    handles.commit().read().recover();
    assert_eq!(handles.commit().cache_path(), Some(primary.as_path()));
    assert_eq!(args_identity(handles.commit().read()), Some(arguments));
    let metadata = std::fs::metadata(&input).unwrap();
    note_input(
        handles.recorder(),
        input.to_str().unwrap(),
        b"input",
        bald_input_name::note_time(&metadata),
        true,
        None,
    );
    persist_best_effort(
        finish_recording(handles.commit(), Vec::new()).unwrap(),
        true,
    );
    assert_eq!(
        std::fs::read(&compact).unwrap(),
        b"leave this prospective record alone"
    );
    let storage = LinkStorage::new();
    let fresh = open_for_output(&storage, &CacheMode::Path(primary), &out, 7, 8, 0, true).unwrap();
    assert_eq!(
        fresh.loaded().unwrap().args_hash,
        fresh.arguments().args_hash()
    );
    assert!(fresh.loaded().unwrap().incremental);
    let notes = DecodedCacheNotes::decode(
        fresh.loaded().unwrap().notes,
        fresh.loaded().unwrap().notes_off,
    )
    .unwrap();
    assert_eq!(notes.counts.notes, 1);
}
