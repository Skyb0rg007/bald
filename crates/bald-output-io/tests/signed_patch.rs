#![cfg(target_os = "macos")]

use bald_output_io::{OutputTransaction, stage_signed_patch};
use std::os::unix::fs::{FileExt as _, MetadataExt as _, PermissionsExt as _};

#[test]
fn signed_patches_replace_the_inode_and_roll_back_without_changing_the_predecessor() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("app");
    std::fs::write(&path, b"old signed image").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    let old_inode = file.metadata().unwrap().ino();
    let transaction = OutputTransaction::default();
    let file = stage_signed_patch(&path, &file, &transaction)
        .unwrap()
        .unwrap();
    assert_ne!(file.metadata().unwrap().ino(), old_inode);
    file.write_all_at(b"new", 0).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"old signed image");
    transaction.publish().unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"new signed image");
    transaction.rollback().unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"old signed image");
    assert_eq!(std::fs::metadata(path).unwrap().ino(), old_inode);
}
