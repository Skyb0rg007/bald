#[cfg(unix)]
use bald_output_io::open_output;
use bald_output_io::{
    OutputMode, OutputTransaction, open_regular_output, write_artifact, write_file,
};
use std::fs;
use std::io::Write;
#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        let serial = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "bald-output-transaction-{}-{serial}",
            std::process::id()
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _cleanup_result = fs::remove_dir_all(&self.0);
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
    transaction.publish().unwrap();
    fs::rename(&output, &detached).unwrap();
    fs::write(&output, b"someone else's file").unwrap();

    let error = transaction.rollback().unwrap_err().to_string();
    assert!(error.contains("different file"), "{error}");
    assert_eq!(fs::read(&output).unwrap(), b"someone else's file");
    assert_eq!(fs::read(&detached).unwrap(), b"partial");
}

#[test]
fn commit_keeps_the_finished_output() {
    let directory = TestDirectory::new();
    let output = directory.path("output");
    let transaction = OutputTransaction::default();
    write_file(&output, b"finished", &transaction, OutputMode::Regular).unwrap();

    transaction.commit().unwrap();
    assert!(transaction.take_superseded().is_empty());
    assert_eq!(fs::read(output).unwrap(), b"finished");
}

#[test]
fn artifact_rollback_restores_an_existing_regular_file() {
    let directory = TestDirectory::new();
    let artifact = directory.path("report");
    fs::write(&artifact, b"previous report").unwrap();
    let transaction = OutputTransaction::default();
    write_artifact(&artifact, b"new report", &transaction).unwrap();

    transaction.rollback().unwrap();
    assert_eq!(fs::read(artifact).unwrap(), b"previous report");
}

#[test]
fn one_transaction_rejects_duplicate_artifact_paths_before_mutation() {
    let directory = TestDirectory::new();
    let artifact = directory.path("report");
    fs::write(&artifact, b"previous report").unwrap();
    let transaction = OutputTransaction::default();
    write_artifact(&artifact, b"first report", &transaction).unwrap();

    let alias = directory.path(".").join("report");
    let error = write_artifact(&alias, b"second report", &transaction)
        .unwrap_err()
        .to_string();
    assert!(error.contains("used more than once"), "{error}");
    // Unpublished, the path still names the previous report.
    assert_eq!(fs::read(&artifact).unwrap(), b"previous report");
    transaction.publish().unwrap();
    assert_eq!(fs::read(&artifact).unwrap(), b"first report");

    transaction.rollback().unwrap();
    assert_eq!(fs::read(artifact).unwrap(), b"previous report");
}

/// Replaces an existing `mode` file at `output` with an executable
/// `replacement` inside a fresh transaction.
#[cfg(unix)]
fn replace_existing(output: &Path, mode: u32, replacement: &[u8]) -> OutputTransaction {
    use std::os::unix::fs::PermissionsExt;

    fs::write(output, b"previous").unwrap();
    fs::set_permissions(output, fs::Permissions::from_mode(mode)).unwrap();
    let transaction = OutputTransaction::default();
    write_file(output, replacement, &transaction, OutputMode::Executable).unwrap();
    transaction
}

#[cfg(unix)]
#[test]
fn rollback_restores_an_output_renamed_aside() {
    use std::os::unix::fs::PermissionsExt;

    let directory = TestDirectory::new();
    let output = directory.path("output");
    let transaction = replace_existing(&output, 0o644, b"replacement");

    transaction.rollback().unwrap();
    assert_eq!(fs::read(&output).unwrap(), b"previous");
    assert_eq!(
        fs::metadata(output).unwrap().permissions().mode() & 0o777,
        0o644
    );
}

#[cfg(unix)]
#[test]
fn rollback_removes_a_reused_output_inode() {
    let directory = TestDirectory::new();
    let output = directory.path("output");
    // The mode a full link creates, under whatever umask: reused in place.
    let mode = bald_output_stage::output_mode(true);
    let transaction = replace_existing(&output, mode, b"partial replacement");

    transaction.rollback().unwrap();
    assert!(!output.exists());
}

#[cfg(unix)]
#[test]
fn commit_exposes_the_superseded_output_for_deferred_cleanup() {
    let directory = TestDirectory::new();
    let output = directory.path("output");
    let transaction = replace_existing(&output, 0o644, b"replacement");

    transaction.commit().unwrap();
    let superseded = transaction.take_superseded();
    assert_eq!(superseded.len(), 1);
    assert_eq!(fs::read(&output).unwrap(), b"replacement");
    assert_eq!(fs::read(&superseded[0]).unwrap(), b"previous");
    fs::remove_file(&superseded[0]).unwrap();
}

#[test]
fn regular_file_reuse_and_hardlink_replacement() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("output");
    let peer = directory.path().join("peer");
    std::fs::write(&path, b"original").unwrap();
    let transaction = OutputTransaction::default();
    let (file, reused) = open_regular_output(&path, &transaction).unwrap();
    assert!(reused);
    drop(file);
    transaction.commit().unwrap();

    std::fs::hard_link(&path, &peer).unwrap();
    let transaction = OutputTransaction::default();
    write_file(&path, b"replacement", &transaction, OutputMode::Regular).unwrap();
    transaction.publish().unwrap();
    assert_eq!(std::fs::read(&peer).unwrap(), b"original");
    assert_eq!(std::fs::read(&path).unwrap(), b"replacement");
    transaction.rollback().unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"original");
    assert_eq!(std::fs::read(&peer).unwrap(), b"original");
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 2);
}

#[test]
fn directory_failure_preserves_existing_contents() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("output");
    std::fs::create_dir(&path).unwrap();
    std::fs::write(path.join("keep"), b"original").unwrap();
    let transaction = OutputTransaction::default();
    assert!(open_regular_output(&path, &transaction).is_err());
    transaction.rollback().unwrap();
    assert_eq!(std::fs::read(path.join("keep")).unwrap(), b"original");
}

#[cfg(unix)]
#[test]
fn symlinks_and_nonexecutable_modes_are_replaced() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt, symlink};
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("output");
    let peer = directory.path().join("peer");
    std::fs::write(&peer, b"original").unwrap();
    symlink(&peer, &path).unwrap();
    let transaction = OutputTransaction::default();
    write_file(&path, b"replacement", &transaction, OutputMode::Regular).unwrap();
    transaction.publish().unwrap();
    assert!(!std::fs::symlink_metadata(&path).unwrap().is_symlink());
    assert_eq!(std::fs::read(&peer).unwrap(), b"original");
    transaction.rollback().unwrap();
    assert!(std::fs::symlink_metadata(&path).unwrap().is_symlink());

    std::fs::remove_file(&path).unwrap();
    std::fs::write(&path, b"original").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let transaction = OutputTransaction::default();
    let (file, reused) = open_output(&path, &transaction).unwrap();
    assert!(!reused);
    drop(file);
    transaction.rollback().unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
    assert_eq!(std::fs::read(&path).unwrap(), b"original");
}

#[cfg(unix)]
#[test]
fn an_unwritable_directory_falls_back_to_writing_in_place() {
    use std::os::unix::fs::PermissionsExt;
    // No working file can be created beside the output: write it in place,
    // as before outputs were staged, rather than fail the link.
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("output");
    std::fs::write(&path, b"original").unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o555)).unwrap();
    let transaction = OutputTransaction::default();
    let written = write_file(&path, b"replacement", &transaction, OutputMode::Regular);
    let committed = written.and_then(|()| transaction.commit());
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    committed.unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"replacement");
}

#[cfg(unix)]
#[test]
fn concurrent_transactions_with_parent_aliases_keep_distinct_working_files() {
    use std::os::unix::fs::symlink;

    let directory = tempfile::tempdir().unwrap();
    let real = directory.path().join("real");
    let alias = directory.path().join("alias");
    fs::create_dir(&real).unwrap();
    symlink(&real, &alias).unwrap();
    let first = OutputTransaction::default();
    let second = OutputTransaction::default();
    let output = real.join("output");
    let alias_output = alias.join("output");
    write_artifact(&output, b"first link", &first).unwrap();
    write_artifact(&alias_output, b"second link", &second).unwrap();

    first.publish().unwrap();
    assert_eq!(fs::read(&output).unwrap(), b"first link");
    second.publish().unwrap();
    assert_eq!(fs::read(&output).unwrap(), b"second link");
    // The earlier transaction cannot roll back a newer link's output.
    assert!(first.rollback().is_err());
    second.rollback().unwrap();
    assert_eq!(fs::read(&output).unwrap(), b"first link");
}

#[cfg(unix)]
#[test]
fn rollback_preserves_an_unrelated_dangling_symlink() {
    use std::os::unix::fs::symlink;

    let directory = tempfile::tempdir().unwrap();
    let output = directory.path().join("output");
    fs::write(&output, b"previous report").unwrap();
    let transaction = OutputTransaction::default();
    write_artifact(&output, b"new report", &transaction).unwrap();
    transaction.publish().unwrap();
    fs::remove_file(&output).unwrap();
    let target = directory.path().join("missing");
    symlink(&target, &output).unwrap();

    let error = transaction.rollback().unwrap_err().to_string();
    assert!(error.contains("occupied"), "{error}");
    assert_eq!(fs::read_link(&output).unwrap(), target);
    // Keep the saved predecessor available for recovery.
    let previous: Vec<_> = fs::read_dir(directory.path())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path != &output)
        .collect();
    assert_eq!(previous.len(), 1);
    assert_eq!(fs::read(&previous[0]).unwrap(), b"previous report");
}

#[test]
fn rollback_does_not_restore_a_replaced_backup() {
    let dir = TestDirectory::new();
    let output = dir.path("backup-owner");
    std::fs::write(&output, b"predecessor").unwrap();
    let transaction = OutputTransaction::default();
    bald_output_io::write_fresh_file(&output, b"candidate", &transaction, OutputMode::Regular)
        .unwrap();
    transaction.publish().unwrap();
    let backup = std::fs::read_dir(output.parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path != &output)
        .unwrap();
    // Retain the original inode so the replacement cannot reuse its number.
    let retained = std::fs::File::open(&backup).unwrap();
    std::fs::remove_file(&backup).unwrap();
    std::fs::write(&backup, b"another actor").unwrap();
    assert!(transaction.rollback().is_err());
    assert!(!output.exists());
    assert_eq!(std::fs::read(&backup).unwrap(), b"another actor");
    drop(retained);
}

#[cfg(unix)]
#[test]
fn rollback_preserves_a_symlink_to_the_owned_inode() {
    let dir = TestDirectory::new();
    let output = dir.path("output");
    let owned = dir.path("owned");
    let transaction = OutputTransaction::default();
    write_file(&output, b"candidate", &transaction, OutputMode::Regular).unwrap();
    transaction.publish().unwrap();
    fs::rename(&output, &owned).unwrap();
    std::os::unix::fs::symlink(&owned, &output).unwrap();
    assert!(transaction.rollback().is_err());
    assert!(output.symlink_metadata().unwrap().is_symlink());
    assert_eq!(fs::read(&owned).unwrap(), b"candidate");
    transaction.rollback().unwrap();
}
