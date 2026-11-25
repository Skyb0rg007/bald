#![cfg(unix)]
use bald_env::CacheMode;
use bald_fast_relink_plan::{FastRelinkMiss, FastVerdict};
use bald_input_cache_state::{
    CacheHandles, finish_recording, note_input_with_size, note_miss, note_warning, open_for_output,
};
use bald_input_name::{changed_recently, note_time};
use bald_input_note::Bytes;
use bald_input_storage::LinkStorage;
use std::path::Path;

struct Fixture {
    dir: tempfile::TempDir,
    arguments: u64,
    published: bool,
}
fn fixture(change: impl FnOnce(&Path), probe: Option<String>) -> Fixture {
    recording(change, probe, true)
}
fn recording(change: impl FnOnce(&Path), probe: Option<String>, private: bool) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let storage = LinkStorage::new();
    let out = dir.path().join("out");
    std::fs::write(&out, b"linked output").unwrap();
    let session = open_for_output(&storage, &CacheMode::Path(dir.path().join("cache")), &out, 42, 42, 0, true).unwrap();
    let arguments = session.arguments().args_hash();
    let handles = CacheHandles::new(Some(&session)).inputs_only();
    for i in 0..129 {
        let path = dir.path().join(format!("{i}.o"));
        let bytes = storage.retain(format!("raw input {i:03}").into_bytes());
        std::fs::write(&path, bytes).unwrap();
        let metadata = std::fs::metadata(&path).unwrap();
        note_input_with_size(
            handles.recorder(),
            path.to_str().unwrap(),
            Bytes::new(bytes, private),
            metadata.len(),
            note_time(&metadata),
            !private || changed_recently(&metadata),
            None,
        );
    }
    note_warning(handles.recorder(), "replay this warning");
    note_miss(handles.recorder(), &dir.path().join("missing.a"));
    if let Some(probe) = probe {
        note_miss(handles.recorder(), Path::new(&probe));
    }
    bald_input_cache_store::settle_output_before_release(handles.commit(), false);
    change(dir.path());
    let finalized = finish_recording(handles.commit(), Vec::new()).unwrap();
    let published = bald_relink_null::publish::publish(finalized).is_ok();
    Fixture { dir, arguments, published }
}
fn proof(f: &Fixture, arguments: u64) -> Option<FastVerdict> {
    proof_kind(f, arguments, false)
}
fn proof_kind(f: &Fixture, arguments: u64, null_only: bool) -> Option<FastVerdict> {
    let storage = LinkStorage::new();
    let side = bald_relink_null::path(&f.dir.path().join("cache"));
    let session =
        open_for_output(&storage, &CacheMode::Path(side), &f.dir.path().join("out"), arguments, 1, 0, false).unwrap();
    let handles = CacheHandles::new(Some(&session));
    Some(if null_only {
        bald_fast_relink_cache::null_relink(handles.commit().read(), &Vec::new, FastRelinkMiss::OrderingInputsChanged)
    } else {
        bald_fast_relink_cache::fast_relink(handles.commit().read(), &Vec::new)
    })
}
#[test]
fn compact_manifest_has_no_patch_tables_and_reuses_the_existing_null_verifier() {
    let f = fixture(|_| {}, None);
    assert!(f.published);
    let bytes = std::fs::read(f.dir.path().join("cache.null")).unwrap();
    let header = bald_input_cache_format::CacheHeader::decode(&bytes).unwrap();
    assert_eq!(header.entry_count, 0);
    assert_eq!(header.rename_args_hash, 0);
    assert_eq!(header.notes_offset, bald_input_cache_format::CacheHeader::data_offset(0).unwrap());
    assert_eq!(header.notes_offset + header.notes_len, bytes.len());
    let mut notes =
        bald_input_cache_notes::DecodedCacheNotes::decode(&bytes[header.notes_offset..], header.notes_offset).unwrap();
    assert_eq!((notes.counts.notes, notes.counts.misses, notes.counts.direct_inputs), (129, 2, 0));
    let mut path_bytes = 0;
    for _ in 0..notes.counts.notes {
        path_bytes += notes.cursor.next_note().unwrap().path.len();
    }
    for _ in 0..notes.counts.misses + notes.counts.direct_inputs {
        path_bytes += notes.cursor.next_path().unwrap().path.len();
    }
    assert!(notes.cursor.is_finished(), "compact record contains data beyond its input manifest");
    // Absolute input paths grow with TMPDIR; they are required proof data,
    // not patch tables. Keep the bound on fixed metadata and alignment slack.
    let fixed_bytes = bytes.len().checked_sub(path_bytes).unwrap();
    assert!(fixed_bytes < 16384, "{fixed_bytes} bytes of fixed metadata and padding");
    match proof(&f, f.arguments).unwrap() {
        FastVerdict::Null(plan) => assert_eq!(plan.warnings, ["replay this warning"]),
        FastVerdict::Patch(_) | FastVerdict::Full(_) => panic!("expected null proof"),
    }
    assert!(!matches!(proof(&f, f.arguments ^ 1), Some(FastVerdict::Null(_))));
}
#[test]
fn new_misses_output_rewrites_and_corruption_cannot_prove_null() {
    for damage in ["miss", "output", "checksum", "truncated", "renamed-output"] {
        let f = fixture(|_| {}, None);
        assert!(f.published);
        let dir = f.dir.path();
        match damage {
            "miss" => std::fs::write(dir.join("missing.a"), b"now exists").unwrap(),
            "output" => {
                let file = std::fs::File::open(dir.join("out")).unwrap();
                let old = file.metadata().unwrap().modified().unwrap();
                std::fs::write(dir.join("out"), b"broken output").unwrap();
                file.set_modified(old).unwrap();
            }
            "checksum" => {
                let p = dir.join("cache.null");
                let mut data = std::fs::read(&p).unwrap();
                *data.last_mut().unwrap() ^= 1;
                std::fs::write(p, data).unwrap();
            }
            "truncated" => std::fs::write(dir.join("cache.null"), b"short").unwrap(),
            _ => {
                std::fs::copy(dir.join("out"), dir.join("new")).unwrap();
                std::fs::rename(dir.join("new"), dir.join("out")).unwrap();
            }
        }
        assert!(!matches!(proof(&f, f.arguments), Some(FastVerdict::Null(_))), "{damage}");
    }
}
#[test]
fn source_replacements_or_restored_mtime_edits_are_never_certified() {
    for private_replacement in [false, true] {
        let f = fixture(
            |dir| {
                let p = dir.join("0.o");
                let old = std::fs::metadata(&p).unwrap().modified().unwrap();
                if private_replacement {
                    std::fs::rename(&p, dir.join("old.o")).unwrap();
                }
                std::fs::write(&p, b"changed input").unwrap();
                std::fs::File::open(p).unwrap().set_modified(old).unwrap();
            },
            None,
        );
        assert!(!f.published || !matches!(proof(&f, f.arguments), Some(FastVerdict::Null(_))));
    }
}
#[test]
fn environment_records_remain_part_of_the_proof_even_with_a_valid_checksum() {
    let mut probe = bald_input_cache_notes::environment::snapshot(&[bald_env::Var::Path]).into_bytes();
    let i = probe.len() - 2;
    probe[i] = if probe[i] == b'f' { b'0' } else { b'f' };
    let f = fixture(|_| {}, Some(String::from_utf8(probe).unwrap()));
    assert!(f.published);
    assert!(!matches!(proof(&f, f.arguments), Some(FastVerdict::Null(_))));
}
#[test]
fn published_output_identity_precedes_teardown_and_does_not_certify_a_late_rewrite() {
    let f = fixture(
        |dir| {
            std::fs::write(dir.join("out"), b"late rewrite!").unwrap();
        },
        None,
    );
    assert!(f.published);
    assert!(!matches!(proof(&f, f.arguments), Some(FastVerdict::Null(_))));
}

#[test]
fn borrowed_racy_generations_cannot_certify_output_even_when_paths_still_match() {
    let f = recording(|_| {}, None, false);
    assert!(!f.published);
    assert!(!f.dir.path().join("cache.null").exists());
}

#[test]
fn null_only_proof_repairs_identical_bytes_without_patch_tables_and_declines_edits() {
    let f = fixture(|_| {}, None);
    assert!(f.published);
    let side = f.dir.path().join("cache.null");
    let output = f.dir.path().join("out");
    let cache_bytes = std::fs::read(&side).unwrap();
    let output_bytes = std::fs::read(&output).unwrap();
    let input = f.dir.path().join("0.o");
    let mut data = std::fs::read(&input).unwrap();
    for churn in [false, true] {
        if churn {
            std::fs::write(&input, &data).unwrap();
        }
        match proof_kind(&f, f.arguments, true).unwrap() {
            FastVerdict::Null(plan) => assert_eq!(plan.warnings, ["replay this warning"]),
            FastVerdict::Patch(_) | FastVerdict::Full(_) => panic!("expected null-only proof"),
        }
    }
    data[0] ^= 0x20;
    std::fs::write(&input, data).unwrap();
    assert!(matches!(
        proof_kind(&f, f.arguments, true),
        Some(FastVerdict::Full(FastRelinkMiss::OrderingInputsChanged))
    ));
    assert_eq!(std::fs::read(side).unwrap(), cache_bytes);
    assert_eq!(std::fs::read(output).unwrap(), output_bytes);
}
