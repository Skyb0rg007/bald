#![cfg(target_os = "linux")]
//! Preparing an output that may not be overwritten in place: a shared
//! library another process has mapped.

use bald_output_io::OutputTransaction;
use bald_output_prepopulate::preparation::LayoutPrepopulate;
use bald_output_prepopulate::prepopulate_supported_on_file_system;
use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

#[test]
fn an_output_that_may_not_be_reused_is_prepared_as_a_new_file() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("lib.so");
    let old = vec![0xa5; (2 << 20) + 17];
    fs::write(&path, &old).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    if !prepopulate_supported_on_file_system(&fs::File::open(&path).unwrap()) {
        return;
    }
    let inode = fs::metadata(&path).unwrap().ino();
    // Mapped as a loader maps it, its descriptor closed.
    let loaded = unsafe { memmap2::Mmap::map(&fs::File::open(&path).unwrap()) }.unwrap();

    // Abandoned, the preparation puts the old output back.
    let abandoned = OutputTransaction::default();
    abandoned.reuse_in_place_only_when_unused();
    let prepared =
        LayoutPrepopulate::start(abandoned.staging(), &path, (4 << 20, 4 << 20), 4, false).unwrap();
    drop(prepared.expect("an existing output once got no preparation"));
    assert_eq!(fs::metadata(&path).unwrap().ino(), inode);
    assert_eq!(fs::read(&path).unwrap(), old);

    // Used, it writes a new file and leaves the old one to the transaction.
    let transaction = OutputTransaction::default();
    transaction.reuse_in_place_only_when_unused();
    let prepared =
        LayoutPrepopulate::start(transaction.staging(), &path, (4 << 20, 4 << 20), 4, false)
            .unwrap()
            .unwrap();
    let (file, _, reused) = prepared.finish(&transaction).unwrap().unwrap();
    assert!(!reused);
    assert_ne!(file.metadata().unwrap().ino(), inode);
    drop(file);
    transaction.rollback().unwrap();
    assert_eq!(fs::metadata(&path).unwrap().ino(), inode);
    assert_eq!(fs::read(&path).unwrap(), old);
    assert_eq!(&loaded[..], old.as_slice());
}
