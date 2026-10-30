#![cfg(unix)]

use bald_output_io::{OutputTransaction, open_output};
use std::io::Write as _;
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::fs::PermissionsExt as _;

#[test]
fn fresh_sparse_output_preserves_predecessor_until_commit_or_rollback() {
    for boundary in [0, 1, 2] {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("image");
        std::fs::write(&path, b"previous image").unwrap();
        std::fs::set_permissions(
            &path,
            std::fs::Permissions::from_mode(bald_output_stage::output_mode(true)),
        )
        .unwrap();
        let previous = std::fs::metadata(&path).unwrap().ino();
        let reader = std::fs::File::open(&path).unwrap();
        // SAFETY: the fresh-output policy must leave the previous inode intact.
        let mapping = unsafe { memmap2::Mmap::map(&reader) }.unwrap();
        let transaction = OutputTransaction::default();
        transaction.staging().prefer_fresh_sparse();
        let (mut file, reused) = open_output(&path, &transaction).unwrap();
        assert!(!reused);
        assert_ne!(file.metadata().unwrap().ino(), previous);
        file.write_all(b"new image").unwrap();
        drop(file);
        assert_eq!(std::fs::read(&path).unwrap(), b"previous image");
        assert_eq!(&*mapping, b"previous image");
        if boundary > 0 {
            transaction.publish().unwrap();
            assert_eq!(std::fs::read(&path).unwrap(), b"new image");
        }
        if boundary == 2 {
            let pending = transaction.commit().unwrap().take_superseded();
            assert_eq!(pending.len(), 1);
            assert_eq!(std::fs::read(&pending[0]).unwrap(), b"previous image");
            std::fs::remove_file(&pending[0]).unwrap();
            assert_eq!(std::fs::read(&path).unwrap(), b"new image");
        } else {
            transaction.rollback().unwrap();
            assert_eq!(std::fs::metadata(&path).unwrap().ino(), previous);
            assert_eq!(std::fs::read(&path).unwrap(), b"previous image");
        }
        assert_eq!(&*mapping, b"previous image");
        // A new transaction still uses the ordinary reuse policy.
        drop(mapping);
        drop(reader);
        let next = OutputTransaction::default();
        let (_, reused) = open_output(&path, &next).unwrap();
        assert!(reused);
    }
}
