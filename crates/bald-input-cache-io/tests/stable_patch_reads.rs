use bald_input_cache_io::{read_stable_patch_candidate, stat_file};
use std::fs::{self, File, FileTimes};

#[test]
fn known_size_reads_preserve_bytes_times_and_limits_at_buffer_boundaries() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("input");
    for len in [0, 1, 8191, 8192, 8193, 21160, 65536, 262144] {
        let bytes: Vec<_> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
        fs::write(&path, &bytes).unwrap();
        let before = stat_file(&File::open(&path).unwrap()).unwrap();
        let (read, time) =
            read_stable_patch_candidate(path.to_str().unwrap(), before, len as u64).unwrap();
        assert_eq!(read, bytes, "len={len}");
        assert_eq!(time.mtime_ns, before.mtime_ns);
        if len != 0 {
            assert!(
                read_stable_patch_candidate(path.to_str().unwrap(), before, len as u64 - 1)
                    .is_none()
            );
        }
    }
}

#[test]
fn known_size_reads_refuse_truncated_and_grown_files() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("input");
    for new_len in [0, 8192, 21159, 21161, 30000] {
        fs::write(&path, vec![1; 21160]).unwrap();
        let before = stat_file(&File::open(&path).unwrap()).unwrap();
        fs::write(&path, vec![2; new_len]).unwrap();
        assert!(
            read_stable_patch_candidate(path.to_str().unwrap(), before, 21160).is_none(),
            "new_len={new_len}"
        );
    }
}

#[test]
fn known_size_reads_refuse_same_length_replacement_with_the_old_timestamp() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("input");
    let replacement = dir.path().join("replacement");
    fs::write(&path, vec![1; 21160]).unwrap();
    let file = File::open(&path).unwrap();
    let before = stat_file(&file).unwrap();
    let modified = file.metadata().unwrap().modified().unwrap();
    fs::write(&replacement, vec![2; 21160]).unwrap();
    File::options()
        .write(true)
        .open(&replacement)
        .unwrap()
        .set_times(FileTimes::new().set_modified(modified))
        .unwrap();
    // Close the original handle before replacement, including on Windows.
    drop(file);
    fs::rename(&replacement, &path).unwrap();
    let after = stat_file(&File::open(&path).unwrap()).unwrap();
    assert_eq!((after.size, after.mtime_ns), (before.size, before.mtime_ns));
    assert!(read_stable_patch_candidate(path.to_str().unwrap(), before, 21160).is_none());
}
