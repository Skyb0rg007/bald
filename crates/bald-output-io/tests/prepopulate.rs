#![cfg(target_os = "linux")]
use bald_output_io::{LayoutPrepopulate, OutputTransaction, prepopulate_supported_on_file_system};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

#[test]
fn prepared_existing_output_survives_abort_and_retains_its_inode() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("out");
    let bytes = vec![0xa5; (2 << 20) + 17];
    std::fs::write(&path, &bytes).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    if !prepopulate_supported_on_file_system(&std::fs::File::open(&path).unwrap()) {
        return;
    }
    let inode = std::fs::metadata(&path).unwrap().ino();
    drop(
        LayoutPrepopulate::start(&path, 4 << 20, 4, false)
            .unwrap()
            .unwrap(),
    );
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    let prepared = LayoutPrepopulate::start(&path, 4 << 20, 4, false)
        .unwrap()
        .unwrap();
    let transaction = OutputTransaction::default();
    let (file, map, reused) = prepared.finish(&transaction).unwrap();
    assert!(reused);
    assert_eq!(file.metadata().unwrap().ino(), inode);
    assert_eq!(&*map, bytes.as_slice());
    transaction.commit();
}

#[test]
fn preparation_rejects_replaced_output_without_deleting_replacement() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("out");
    std::fs::write(&path, vec![0x33; 8192]).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    if !prepopulate_supported_on_file_system(&std::fs::File::open(&path).unwrap()) {
        return;
    }
    let prepared = LayoutPrepopulate::start(&path, 8192, 2, false)
        .unwrap()
        .unwrap();
    std::fs::rename(&path, directory.path().join("old")).unwrap();
    std::fs::write(&path, b"replacement").unwrap();
    assert!(prepared.finish(&OutputTransaction::default()).is_err());
    assert_eq!(std::fs::read(path).unwrap(), b"replacement");
}
