#![cfg(unix)]

use std::os::unix::fs::FileTypeExt as _;
use std::path::Path;

/// A side artifact named by a FIFO or a device is written through it, the
/// node left in place, rather than replaced by a regular file.
#[test]
fn artifacts_write_through_fifos_and_devices() {
    let dir = tempfile::tempdir().unwrap();
    let fifo = dir.path().join("report.fifo");
    let name = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
    // SAFETY: a NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    let reader = {
        let fifo = fifo.clone();
        std::thread::spawn(move || std::fs::read(fifo).unwrap())
    };
    let transaction = bald_output_io::OutputTransaction::default();
    bald_output_io::write_artifact(&fifo, b"rule\n", &transaction).unwrap();
    bald_output_io::write_artifact(Path::new("/dev/null"), b"rule\n", &transaction).unwrap();
    bald_output_io::write_file(
        Path::new("/dev/null"),
        b"image",
        &transaction,
        bald_output_io::OutputMode::Regular,
    )
    .unwrap();
    transaction.commit().unwrap();
    // Checked before joining: a reader of a replaced FIFO waits forever.
    assert!(
        std::fs::symlink_metadata(&fifo)
            .unwrap()
            .file_type()
            .is_fifo()
    );
    assert_eq!(reader.join().unwrap(), b"rule\n");
    assert!(
        std::fs::metadata("/dev/null")
            .unwrap()
            .file_type()
            .is_char_device()
    );
}
