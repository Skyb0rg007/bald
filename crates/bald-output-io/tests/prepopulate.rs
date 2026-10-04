#![cfg(target_os = "linux")]
use bald_output_io::{LayoutPrepopulate, OutputTransaction, prepopulate_supported_on_file_system};
use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

/// Writes an executable `out` in `directory`, or `None` when its file system
/// cannot prepopulate.
fn existing_output(directory: &Path, contents: &[u8]) -> Option<PathBuf> {
    let path = directory.join("out");
    fs::write(&path, contents).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    prepopulate_supported_on_file_system(&fs::File::open(&path).unwrap()).then_some(path)
}

#[test]
fn prepared_existing_output_survives_abort_and_retains_its_inode() {
    let directory = tempfile::tempdir().unwrap();
    let bytes = vec![0xa5; (2 << 20) + 17];
    let Some(path) = existing_output(directory.path(), &bytes) else {
        return;
    };
    let inode = fs::metadata(&path).unwrap().ino();
    drop(
        LayoutPrepopulate::start(&path, (4 << 20, 4 << 20), 4, false)
            .unwrap()
            .unwrap(),
    );
    assert_eq!(fs::read(&path).unwrap(), bytes);
    let prepared = LayoutPrepopulate::start(&path, (4 << 20, 4 << 20), 4, false)
        .unwrap()
        .unwrap();
    let transaction = OutputTransaction::default();
    let (file, map, reused) = prepared.finish(&transaction).unwrap().unwrap();
    assert!(reused);
    assert_eq!(file.metadata().unwrap().ino(), inode);
    assert_eq!(&*map, bytes.as_slice());
    transaction.commit();
}

#[test]
fn preparation_rejects_replaced_output_without_deleting_replacement() {
    let directory = tempfile::tempdir().unwrap();
    let Some(path) = existing_output(directory.path(), &[0x33; 8192]) else {
        return;
    };
    let prepared = LayoutPrepopulate::start(&path, (8192, 8192), 2, false)
        .unwrap()
        .unwrap();
    fs::rename(&path, directory.path().join("old")).unwrap();
    fs::write(&path, b"replacement").unwrap();
    assert!(prepared.finish(&OutputTransaction::default()).is_err());
    assert_eq!(fs::read(path).unwrap(), b"replacement");
}
