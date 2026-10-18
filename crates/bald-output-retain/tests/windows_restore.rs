#![cfg(windows)]

use bald_input_cache_io::stat_path;
use bald_output_retain::{path_beside, restore, retain};

#[test]
fn a_replaced_retained_output_cannot_be_restored_by_size_and_mtime() {
    let dir = tempfile::tempdir().unwrap();
    let output = dir.path().join("app.exe");
    let cache = dir.path().join("cache");
    std::fs::write(&output, b"linked bytes").unwrap();
    let (metadata, identity) = stat_path(&output).unwrap();
    retain(&output, &cache);
    std::fs::remove_file(&output).unwrap();
    assert!(restore(&output, &cache, identity));
    assert_eq!(stat_path(&output).unwrap().1, identity);
    // Keep the real file alive while replacing the retained pathname, just
    // as a cache-copying tool can do while preserving size and timestamps.
    let kept = path_beside(&cache);
    std::fs::remove_file(&kept).unwrap();
    std::fs::rename(&output, dir.path().join("original.exe")).unwrap();
    std::fs::write(&kept, b"edited bytes").unwrap();
    std::fs::File::options()
        .write(true)
        .open(&kept)
        .unwrap()
        .set_modified(metadata.modified().unwrap())
        .unwrap();
    let replacement = stat_path(&kept).unwrap().1;
    assert_eq!(replacement.size, identity.size);
    assert_eq!(replacement.mtime_ns, identity.mtime_ns);
    assert_ne!(replacement.inode, identity.inode);
    assert!(!restore(&output, &cache, identity));
    assert!(!output.exists());
}
