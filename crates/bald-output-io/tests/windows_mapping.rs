#![cfg(windows)]
use bald_output_io::{OutputMode, OutputTransaction, write_file, write_pdb_artifact};

#[test]
fn mapped_artifacts_are_readable_and_rollback_preserves_hardlink_peer() {
    let nonce = std::time::SystemTime::UNIX_EPOCH
        .elapsed()
        .unwrap()
        .as_nanos();
    let directory =
        std::env::temp_dir().join(format!("bald-pdb-map-{}-{nonce}", std::process::id()));
    std::fs::create_dir(&directory).unwrap();
    let peer = directory.join("peer.pdb");
    let output = directory.join("output.pdb");
    std::fs::write(&peer, b"previous pdb").unwrap();
    std::fs::hard_link(&peer, &output).unwrap();
    let mut bytes = vec![0u8; 64 * 1024 * 1024 + 117];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = (i as u8).wrapping_mul(37);
    }
    let magic = b"Microsoft C/C++ MSF 7.00";
    bytes[..magic.len()].copy_from_slice(magic);
    let transaction = OutputTransaction::default();
    assert!(
        bald_output_windows_map::local_mapping(
            &transaction.resolve(&output),
            &std::fs::File::open(&output).unwrap()
        ),
        "mapping regression requires local NTFS/ReFS temporary storage"
    );
    write_pdb_artifact(&output, bytes.len(), &transaction, &mut |out| {
        out.copy_from_slice(&bytes);
        Ok(())
    })
    .unwrap();
    transaction.publish().unwrap();
    assert_eq!(std::fs::read(&output).unwrap(), bytes);
    assert_eq!(std::fs::read(&peer).unwrap(), b"previous pdb");
    transaction.rollback().unwrap();
    assert_eq!(std::fs::read(&output).unwrap(), b"previous pdb");
    let transaction = OutputTransaction::default();
    write_file(&output, &bytes, &transaction, OutputMode::Regular).unwrap();
    transaction.publish().unwrap();
    assert_eq!(std::fs::read(&output).unwrap(), bytes);
    assert_eq!(std::fs::read(&peer).unwrap(), b"previous pdb");
    transaction.rollback().unwrap();
    assert_eq!(std::fs::read(&output).unwrap(), b"previous pdb");
    let transaction = OutputTransaction::default();
    assert!(
        write_pdb_artifact(&output, bytes.len(), &transaction, &mut |out| {
            out[..magic.len()].copy_from_slice(magic);
            anyhow::bail!("injected population failure")
        })
        .is_err()
    );
    transaction.rollback().unwrap();
    assert_eq!(std::fs::read(&output).unwrap(), b"previous pdb");
    assert_eq!(std::fs::read(&peer).unwrap(), b"previous pdb");
    // Reusing a single-link output must replace every byte and truncate
    // stale tails, including when both versions take the mapped path.
    std::fs::remove_file(&output).unwrap();
    let transaction = OutputTransaction::default();
    write_file(&output, &bytes, &transaction, OutputMode::Regular).unwrap();
    transaction.commit().unwrap();
    bytes.truncate(bytes.len() - 113);
    bytes.fill(0xa7);
    let transaction = OutputTransaction::default();
    write_file(&output, &bytes, &transaction, OutputMode::Regular).unwrap();
    transaction.commit().unwrap();
    assert_eq!(std::fs::read(&output).unwrap(), bytes);
    std::fs::remove_dir_all(directory).unwrap();
}
