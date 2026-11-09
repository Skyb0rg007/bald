#![cfg(target_os = "linux")]

use bald_output_io::{OutputMode, OutputTransaction, stage_for_patch};
use std::os::unix::fs::MetadataExt as _;

#[test]
fn refused_patch_keeps_the_existing_output_in_place() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("out");
    std::fs::write(&path, b"original bytes").unwrap();
    let inode = std::fs::metadata(&path).unwrap().ino();
    let file = std::fs::OpenOptions::new().read(true).write(true).open(&path).unwrap();
    // On a lease-capable filesystem this independent reader blocks the
    // write lease; OverlayFS rejects reuse before attempting the lease.
    let reader = std::fs::File::open(&path).unwrap();
    let transaction = OutputTransaction::default();
    transaction.reuse_in_place_only_when_unused();

    let error = stage_for_patch(&path, &file, &transaction, OutputMode::Regular).unwrap_err().to_string();
    assert!(error.contains("OverlayFS") || error.contains("exclusive output lease check failed"), "{error}");
    assert!(!error.contains("loaded by another process"), "a refusal alone does not establish this: {error}");
    assert_eq!(std::fs::read(&path).unwrap(), b"original bytes");
    assert_eq!(std::fs::metadata(&path).unwrap().ino(), inode);
    assert_eq!(transaction.resolve(&path), path);
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
    drop(reader);
}
