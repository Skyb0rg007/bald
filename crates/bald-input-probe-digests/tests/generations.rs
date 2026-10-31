#![cfg(target_os = "linux")]
use bald_input_name::note_time;
use bald_input_probe_digests::{Digests, Generation};
use std::fs::{File, FileTimes};
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;

fn record(digests: &Digests, path: &Path, hash: u64) -> std::fs::Metadata {
    std::thread::sleep(std::time::Duration::from_millis(35));
    let metadata = File::open(path).unwrap().metadata().unwrap();
    let generation = Generation::opened(&metadata).expect("fine Linux change clock");
    digests.record(path, Some(generation), hash);
    metadata
}

#[test]
fn only_the_bound_whole_view_and_time_can_use_a_probe() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("archive.a");
    let bytes = b"!<arch>\nraw archive";
    std::fs::write(&path, bytes).unwrap();
    let digests = Digests::default();
    let before = record(&digests, &path, 123);
    let time = note_time(&before);
    assert_eq!(digests.get(&path, bytes, time), None);
    digests.bind(&File::open(&path).unwrap(), &before, bytes, time);
    assert_eq!(digests.get(&path, bytes, time), Some(123));
    let separate = bytes.to_vec();
    assert_eq!(digests.get(&path, &separate, time), None);
    assert_eq!(digests.get(&path, &bytes[1..], time), None);
    assert_eq!(
        digests.get(
            &path,
            bytes,
            bald_input_name::NoteTime {
                stamp: !time.stamp,
                ..time
            }
        ),
        None
    );
    std::fs::remove_file(&path).unwrap();
    assert_eq!(digests.get(&path, bytes, time), None);
}

#[test]
fn equal_size_and_restored_mtime_do_not_certify_a_replacement_inode() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("archive.a");
    let bytes = b"!<arch>\nold archive";
    std::fs::write(&path, bytes).unwrap();
    let digests = Digests::default();
    let before = record(&digests, &path, 123);
    let time = note_time(&before);
    let old = File::open(&path).unwrap();
    digests.bind(&old, &before, bytes, time);
    let replacement = directory.path().join("replacement");
    std::fs::write(&replacement, b"!<arch>\nnew archive").unwrap();
    File::open(&replacement)
        .unwrap()
        .set_times(FileTimes::new().set_modified(before.modified().unwrap()))
        .unwrap();
    std::fs::rename(&replacement, &path).unwrap();
    assert_eq!(
        std::fs::metadata(&path).unwrap().modified().unwrap(),
        before.modified().unwrap()
    );
    assert_eq!(digests.get(&path, bytes, time), None);
    let new_data = std::fs::read(&path).unwrap();
    let file = File::open(&path).unwrap();
    let metadata = file.metadata().unwrap();
    digests.bind(&file, &metadata, &new_data, note_time(&metadata));
    assert_eq!(digests.get(&path, &new_data, note_time(&metadata)), None);
}

#[test]
fn restored_mtime_does_not_hide_writes_before_or_after_loader_admission() {
    for after_bind in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("archive.a");
        let bytes = b"!<arch>\nold archive";
        std::fs::write(&path, bytes).unwrap();
        let digests = Digests::default();
        let before = record(&digests, &path, 123);
        let time = note_time(&before);
        let file = File::open(&path).unwrap();
        if after_bind {
            digests.bind(&file, &before, bytes, time);
        }
        let mut writer = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        writer.seek(SeekFrom::Start(8)).unwrap();
        writer.write_all(b"new archive").unwrap();
        writer
            .set_times(FileTimes::new().set_modified(before.modified().unwrap()))
            .unwrap();
        if !after_bind {
            digests.bind(&file, &before, bytes, time);
        }
        assert_eq!(digests.get(&path, bytes, time), None);
    }
}

#[test]
fn a_probe_cannot_be_registered_for_a_generation_that_already_moved() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("archive.a");
    let bytes = b"!<arch>\nold archive";
    std::fs::write(&path, bytes).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(35));
    let before = std::fs::metadata(&path).unwrap();
    let generation = Generation::opened(&before).unwrap();
    std::fs::write(&path, b"!<arch>\nnew archive").unwrap();
    let digests = Digests::default();
    digests.record(&path, Some(generation), 123);
    digests.bind(
        &File::open(&path).unwrap(),
        &before,
        bytes,
        note_time(&before),
    );
    assert_eq!(digests.get(&path, bytes, note_time(&before)), None);
}

#[test]
fn unrelated_sessions_and_unknown_digests_never_supply_hints() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("archive.a");
    let bytes = b"!<arch>\nraw archive";
    std::fs::write(&path, bytes).unwrap();
    let digests = Digests::default();
    let before = record(&digests, &path, 0);
    let time = note_time(&before);
    let file = File::open(&path).unwrap();
    digests.bind(&file, &before, bytes, time);
    assert_eq!(digests.get(&path, bytes, time), None);
    record(&digests, &path, 123);
    digests.bind(&file, &before, bytes, time);
    assert_eq!(digests.get(&path, bytes, time), Some(123));
    let other = Digests::default();
    other.bind(&file, &before, bytes, time);
    assert_eq!(other.get(&path, bytes, time), None);
}

#[test]
fn disagreeing_hashes_disable_a_generation_including_bound_views() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("archive.a");
    let bytes = b"!<arch>\nraw archive";
    std::fs::write(&path, bytes).unwrap();
    let digests = Digests::default();
    let before = record(&digests, &path, 123);
    let time = note_time(&before);
    digests.bind(&File::open(&path).unwrap(), &before, bytes, time);
    assert_eq!(digests.get(&path, bytes, time), Some(123));
    digests.record(&path, Generation::opened(&before), 456);
    assert_eq!(digests.get(&path, bytes, time), None);
}

#[test]
fn recent_handle_observations_cannot_register_a_digest() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("archive.a");
    std::fs::write(&path, b"raw").unwrap();
    let metadata = File::open(&path).unwrap().metadata().unwrap();
    // This test has no wall-clock assertion: if descheduled beyond the guard,
    // that observation may already be settled and cannot exercise recency.
    if bald_input_name::changed_recently(&metadata) {
        assert!(Generation::opened(&metadata).is_none());
    }
}
