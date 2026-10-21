#![cfg(target_os = "linux")]
use bald_output_io::OutputTransaction;
use bald_output_prepopulate::preparation::LayoutPrepopulate;
use bald_output_prepopulate::prepopulate_supported_on_file_system;
use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

/// Writes an executable `out` in `directory`, with the mode a link creates
/// under the current umask so it is reused in place, or `None` when its file
/// system cannot prepopulate.
fn existing_output(directory: &Path, contents: &[u8]) -> Option<PathBuf> {
    let path = directory.join("out");
    fs::write(&path, contents).unwrap();
    let mode = bald_output_stage::output_mode(true);
    fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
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
    let abandoned = OutputTransaction::default();
    drop(
        LayoutPrepopulate::start(abandoned.staging(), &path, (4 << 20, 4 << 20), 4, false)
            .unwrap()
            .unwrap(),
    );
    assert_eq!(fs::read(&path).unwrap(), bytes);
    let transaction = OutputTransaction::default();
    let prepared =
        LayoutPrepopulate::start(transaction.staging(), &path, (4 << 20, 4 << 20), 4, false)
            .unwrap()
            .unwrap();
    let (file, map, reused) = prepared.finish(&transaction).unwrap().unwrap();
    assert!(reused);
    assert_eq!(file.metadata().unwrap().ino(), inode);
    assert_eq!(&*map, bytes.as_slice());
    transaction.commit().unwrap();
}

#[test]
fn preparation_rejects_replaced_output_without_deleting_replacement() {
    let directory = tempfile::tempdir().unwrap();
    let Some(path) = existing_output(directory.path(), &[0x33; 8192]) else {
        return;
    };
    let transaction = OutputTransaction::default();
    let prepared = LayoutPrepopulate::start(transaction.staging(), &path, (8192, 8192), 2, false)
        .unwrap()
        .unwrap();
    // Another process replaces the file being prepared.
    let working = transaction.staging().working_path(&path).unwrap();
    fs::rename(&working, directory.path().join("old")).unwrap();
    fs::write(&working, b"replacement").unwrap();
    assert!(prepared.finish(&transaction).is_err());
    assert_eq!(fs::read(&working).unwrap(), b"replacement");
    assert!(!path.exists(), "someone else's file was published");
}
