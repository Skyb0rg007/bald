//! The kept copy of a large output is written over the file the output
//! before it was, once nothing else names that file.
#![cfg(target_os = "linux")]
use bald_output_retain::{path_beside, restore, retain};
use std::os::unix::fs::{FileExt as _, MetadataExt as _};

#[test]
fn the_last_outputs_file_becomes_the_next_copy() {
    let directory = tempfile::tempdir().unwrap();
    let (output, cache) = (directory.path().join("program"), directory.path().join("program.bald-cache"));
    let uplifted = directory.path().join("uplifted");
    let kept = path_beside(&cache);
    let len = 80 << 20;
    let write = |at: u64, bytes: &[u8]| {
        let file = std::fs::File::options().write(true).create(true).truncate(false).open(&output).unwrap();
        file.set_len(len).unwrap();
        file.write_all_at(bytes, at).unwrap();
    };
    let identity = |path: &std::path::Path| bald_input_name::metadata_identity(&std::fs::metadata(path).unwrap());
    write(4096, b"the first link's");
    retain(&output, &cache);
    assert_eq!(std::fs::read(&kept).unwrap(), std::fs::read(&output).unwrap());
    let mut files = Vec::new();
    for round in 0..3u8 {
        // cargo names the output, the compiler deletes it, and the next
        // link patches the copy put back in its place.
        let (was, expected) = (std::fs::metadata(&output).unwrap().ino(), identity(&output));
        let _ = std::fs::remove_file(&uplifted);
        std::fs::hard_link(&output, &uplifted).unwrap();
        std::fs::remove_file(&output).unwrap();
        assert!(restore(&output, &cache, expected));
        write((30 << 20) + u64::from(round), &[round + 1; 9000]);
        // While cargo's name is the old output's, it is not written.
        retain(&output, &cache);
        assert_eq!(std::fs::read(&kept).unwrap(), std::fs::read(&output).unwrap());
        assert_eq!(std::fs::read(&uplifted).unwrap()[4096..4112], *b"the first link's");
        assert_ne!(std::fs::metadata(&kept).unwrap().ino(), was);
        // Once it has gone, the copy after the next link is that file.
        let (was, expected) = (std::fs::metadata(&output).unwrap().ino(), identity(&output));
        std::fs::remove_file(&uplifted).unwrap();
        std::fs::remove_file(&output).unwrap();
        assert!(restore(&output, &cache, expected));
        write((50 << 20) + u64::from(round), &[round + 9; 100]);
        retain(&output, &cache);
        assert_eq!(std::fs::read(&kept).unwrap(), std::fs::read(&output).unwrap());
        assert_ne!(std::fs::metadata(&kept).unwrap().ino(), std::fs::metadata(&output).unwrap().ino());
        files.push(std::fs::metadata(&kept).unwrap().ino() == was);
    }
    // Where the file system grants no lease, every copy is a new file.
    assert!(files.iter().all(|&again| again) || files.iter().all(|&again| !again), "{files:?}");
    if std::env::var_os("BALD_TEST_SPARE").is_some() {
        assert!(files[0]);
    }
}
