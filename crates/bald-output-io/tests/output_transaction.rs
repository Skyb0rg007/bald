use bald_output_io::{
    OutputMode, OutputTransaction, open_regular_output, write_artifact, write_file,
};
use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

struct TestDirectory(std::path::PathBuf);

impl TestDirectory {
    fn new() -> Self {
        let serial = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "bald-output-transaction-{}-{serial}",
            std::process::id()
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn path(&self, name: &str) -> std::path::PathBuf {
        self.0.join(name)
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _cleanup_result = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn rollback_removes_a_fresh_partial_output() {
    let directory = TestDirectory::new();
    let output = directory.path("fresh");
    let transaction = OutputTransaction::default();
    let (mut file, reused) = open_regular_output(&output, &transaction).unwrap();
    assert!(!reused);
    file.write_all(b"partial").unwrap();

    transaction.rollback().unwrap();
    assert!(!output.exists());
}

#[test]
fn dropping_an_open_transaction_rolls_back() {
    let directory = TestDirectory::new();
    let output = directory.path("dropped");
    {
        let transaction = OutputTransaction::default();
        write_file(&output, b"partial", &transaction, OutputMode::Regular).unwrap();
    }
    assert!(!output.exists());
}

#[test]
fn rollback_never_removes_a_replacement_inode() {
    let directory = TestDirectory::new();
    let output = directory.path("output");
    let detached = directory.path("detached");
    let transaction = OutputTransaction::default();
    write_file(&output, b"partial", &transaction, OutputMode::Regular).unwrap();
    std::fs::rename(&output, &detached).unwrap();
    std::fs::write(&output, b"someone else's file").unwrap();

    let error = transaction.rollback().unwrap_err().to_string();
    assert!(error.contains("different file"), "{error}");
    assert_eq!(std::fs::read(&output).unwrap(), b"someone else's file");
    assert_eq!(std::fs::read(&detached).unwrap(), b"partial");
}

#[test]
fn commit_keeps_the_finished_output() {
    let directory = TestDirectory::new();
    let output = directory.path("output");
    let transaction = OutputTransaction::default();
    write_file(&output, b"finished", &transaction, OutputMode::Regular).unwrap();

    transaction.commit();
    assert!(transaction.take_superseded().is_empty());
    assert_eq!(std::fs::read(output).unwrap(), b"finished");
}

#[test]
fn artifact_rollback_restores_an_existing_regular_file() {
    let directory = TestDirectory::new();
    let artifact = directory.path("report");
    std::fs::write(&artifact, b"previous report").unwrap();
    let transaction = OutputTransaction::default();
    write_artifact(&artifact, b"new report", &transaction).unwrap();

    transaction.rollback().unwrap();
    assert_eq!(std::fs::read(artifact).unwrap(), b"previous report");
}

#[test]
fn one_transaction_rejects_duplicate_artifact_paths_before_mutation() {
    let directory = TestDirectory::new();
    let artifact = directory.path("report");
    std::fs::write(&artifact, b"previous report").unwrap();
    let transaction = OutputTransaction::default();
    write_artifact(&artifact, b"first report", &transaction).unwrap();

    let alias = directory.path(".").join("report");
    let error = write_artifact(&alias, b"second report", &transaction)
        .unwrap_err()
        .to_string();
    assert!(error.contains("used more than once"), "{error}");
    assert_eq!(std::fs::read(&artifact).unwrap(), b"first report");

    transaction.rollback().unwrap();
    assert_eq!(std::fs::read(artifact).unwrap(), b"previous report");
}

#[cfg(unix)]
#[test]
fn rollback_restores_an_output_renamed_aside() {
    use std::os::unix::fs::PermissionsExt;

    let directory = TestDirectory::new();
    let output = directory.path("output");
    std::fs::write(&output, b"previous").unwrap();
    std::fs::set_permissions(&output, std::fs::Permissions::from_mode(0o644)).unwrap();
    let transaction = OutputTransaction::default();
    write_file(
        &output,
        b"replacement",
        &transaction,
        OutputMode::Executable,
    )
    .unwrap();

    transaction.rollback().unwrap();
    assert_eq!(std::fs::read(&output).unwrap(), b"previous");
    assert_eq!(
        std::fs::metadata(output).unwrap().permissions().mode() & 0o777,
        0o644
    );
}

#[cfg(unix)]
#[test]
fn rollback_removes_a_reused_output_inode() {
    use std::os::unix::fs::PermissionsExt;

    let directory = TestDirectory::new();
    let output = directory.path("output");
    std::fs::write(&output, b"previous").unwrap();
    std::fs::set_permissions(&output, std::fs::Permissions::from_mode(0o755)).unwrap();
    let transaction = OutputTransaction::default();
    write_file(
        &output,
        b"partial replacement",
        &transaction,
        OutputMode::Executable,
    )
    .unwrap();

    transaction.rollback().unwrap();
    assert!(!output.exists());
}

#[cfg(unix)]
#[test]
fn commit_exposes_the_superseded_output_for_deferred_cleanup() {
    use std::os::unix::fs::PermissionsExt;

    let directory = TestDirectory::new();
    let output = directory.path("output");
    std::fs::write(&output, b"previous").unwrap();
    std::fs::set_permissions(&output, std::fs::Permissions::from_mode(0o644)).unwrap();
    let transaction = OutputTransaction::default();
    write_file(
        &output,
        b"replacement",
        &transaction,
        OutputMode::Executable,
    )
    .unwrap();

    transaction.commit();
    let superseded = transaction.take_superseded();
    assert_eq!(superseded.len(), 1);
    assert_eq!(std::fs::read(&output).unwrap(), b"replacement");
    assert_eq!(std::fs::read(&superseded[0]).unwrap(), b"previous");
    std::fs::remove_file(&superseded[0]).unwrap();
}
