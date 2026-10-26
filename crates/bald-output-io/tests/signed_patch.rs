#![cfg(target_os = "macos")]

use bald_output_io::{OutputTransaction, prepare_signed_patch, stage_prepared_signed_patch};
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
    let pending = prepare_signed_patch(&path, Some(&file), &transaction).unwrap();
    let file = stage_prepared_signed_patch(&path, &file, &transaction, pending)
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

#[test]
fn a_declined_patch_discards_its_prepared_copy_without_touching_the_output() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("app");
    std::fs::write(&path, b"unchanged original").unwrap();
    let file = std::fs::File::open(&path).unwrap();
    let inode = file.metadata().unwrap().ino();
    let transaction = OutputTransaction::default();
    let pending = prepare_signed_patch(&path, Some(&file), &transaction)
        .unwrap()
        .unwrap();
    drop(pending);
    assert_eq!(std::fs::read(&path).unwrap(), b"unchanged original");
    assert_eq!(std::fs::metadata(&path).unwrap().ino(), inode);
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn a_prepared_copy_keeps_its_working_name_claimed_after_the_transaction_drops() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("app");
    std::fs::write(&path, b"old image").unwrap();
    let file = std::fs::File::open(&path).unwrap();
    let transaction = OutputTransaction::default();
    let first = transaction.staging().working_path(&path).unwrap();
    let pending = prepare_signed_patch(&path, Some(&file), &transaction)
        .unwrap()
        .unwrap();
    drop(transaction);
    let other = OutputTransaction::default();
    assert_ne!(other.staging().working_path(&path).unwrap(), first);
    let ready = pending.finish().unwrap().unwrap();
    let third = OutputTransaction::default();
    assert_ne!(third.staging().working_path(&path).unwrap(), first);
    drop(ready);
    let fourth = OutputTransaction::default();
    assert_eq!(fourth.staging().working_path(&path).unwrap(), first);
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn a_large_private_clone_applies_unaligned_writes_and_rejects_out_of_bounds_writes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("app");
    let mut expected = vec![0x5a; 3 << 20];
    std::fs::write(&path, &expected).unwrap();
    let source = std::fs::File::open(&path).unwrap();
    let transaction = OutputTransaction::default();
    let file = bald_output_io::stage_signed_patch(&path, &source, &transaction)
        .unwrap()
        .unwrap();
    let patch = vec![0x73; 32779];
    bald_output_clone::write(&file, &source, &[(4091, &patch)], expected.len() as u64).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), expected);
    expected[4091..4091 + patch.len()].copy_from_slice(&patch);
    assert!(
        bald_output_clone::write(
            &file,
            &source,
            &[(expected.len() as u64, b"x")],
            expected.len() as u64
        )
        .is_err()
    );
    transaction.publish().unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), expected);
    assert_ne!(
        file.metadata().unwrap().ino(),
        source.metadata().unwrap().ino()
    );
    transaction.rollback().unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), vec![0x5a; 3 << 20]);
}

#[test]
fn prepared_copies_complete_in_a_single_worker_pool() {
    rayon::ThreadPoolBuilder::new()
        .num_threads(1)
        .build()
        .unwrap()
        .install(|| {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("app");
            std::fs::write(&path, b"old image").unwrap();
            let source = std::fs::File::open(&path).unwrap();
            let transaction = OutputTransaction::default();
            let pending = prepare_signed_patch(&path, Some(&source), &transaction).unwrap();
            assert!(
                stage_prepared_signed_patch(&path, &source, &transaction, pending)
                    .unwrap()
                    .is_some()
            );
            transaction.rollback().unwrap();
            assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        });
}

#[test]
fn overlapping_writes_preserve_last_write_wins_and_short_bodies_do_not_extend_the_image() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("app");
    std::fs::write(&path, vec![b'x'; 8192]).unwrap();
    let source = std::fs::File::open(&path).unwrap();
    let transaction = OutputTransaction::default();
    let file = bald_output_io::stage_signed_patch(&path, &source, &transaction)
        .unwrap()
        .unwrap();
    bald_output_clone::write(&file, &source, &[(8, b"changed"), (8, b"xxx")], 8192).unwrap();
    let mut bytes = [0; 7];
    file.read_exact_at(&mut bytes, 8).unwrap();
    assert_eq!(&bytes, b"xxxnged");
    for fresh in [false, true] {
        let transaction = OutputTransaction::default();
        let target = directory.path().join(format!("short-{fresh}"));
        std::fs::write(&target, vec![b'x'; 8192]).unwrap();
        let file = if fresh {
            bald_output_io::fresh_signed_patch(&target, &transaction).unwrap()
        } else {
            bald_output_io::stage_signed_patch(&target, &source, &transaction)
                .unwrap()
                .unwrap()
        };
        let page = [b'y'; 4096];
        bald_output_clone::write_pages(
            &file,
            &source,
            std::iter::once((0, page.as_slice())),
            16,
            b"signature",
            fresh,
            &[],
        )
        .unwrap();
        assert_eq!(file.metadata().unwrap().len(), 25);
        let mut bytes = [0; 25];
        file.read_exact_at(&mut bytes, 0).unwrap();
        assert_eq!(&bytes[..16], &[b'y'; 16]);
        assert_eq!(&bytes[16..], b"signature");
    }
}

#[test]
fn private_fresh_bodies_can_be_declined_adopted_and_rolled_back() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("app");
    std::fs::write(&path, b"old signed image").unwrap();
    let inode = std::fs::metadata(&path).unwrap().ino();
    for publish in [false, true] {
        let transaction = OutputTransaction::default();
        let pending = prepare_signed_patch(&path, None, &transaction)
            .unwrap()
            .unwrap();
        let ready = pending.finish().unwrap().unwrap();
        assert_ne!(ready.file().metadata().unwrap().ino(), inode);
        ready.file().write_all_at(b"fresh signed image", 0).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"old signed image");
        if publish {
            let file = bald_output_io::adopt_prepared_artifact(&path, ready, &transaction).unwrap();
            transaction.publish().unwrap();
            assert_eq!(std::fs::read(&path).unwrap(), b"fresh signed image");
            transaction.rollback().unwrap();
            drop(file);
        } else {
            drop(ready);
        }
        assert_eq!(std::fs::read(&path).unwrap(), b"old signed image");
        assert_eq!(std::fs::metadata(&path).unwrap().ino(), inode);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}
