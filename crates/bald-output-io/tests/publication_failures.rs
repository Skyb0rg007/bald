//! Failure injection around publication: between sibling renames, after
//! deferred records ran, and across success/failure/success generations.
use bald_output_io::{OutputTransaction, write_artifact};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

type Log = Arc<Mutex<Vec<String>>>;

fn staged(transaction: &OutputTransaction) -> &OutputTransaction {
    transaction.reuse_in_place_only_when_unused();
    transaction
}

/// A record writes `sidecar` (a cache proof stand-in); its retraction removes it.
fn record_sidecar(transaction: &OutputTransaction, log: &Log, name: &str, sidecar: PathBuf) {
    let (ran, retracted) = (log.clone(), log.clone());
    let (record_name, retract_name) = (format!("record {name}"), format!("retract {name}"));
    let retract_path = sidecar.clone();
    transaction
        .after_publish(
            move || {
                std::fs::write(&sidecar, b"proof").unwrap();
                ran.lock().unwrap().push(record_name);
            },
            move || {
                std::fs::remove_file(&retract_path).unwrap();
                retracted.lock().unwrap().push(retract_name);
            },
        )
        .unwrap();
}

fn names(directory: &Path) -> Vec<String> {
    let mut names: Vec<_> = std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[test]
fn rollback_after_publication_retracts_records_then_restores_sentinels() {
    let directory = tempfile::tempdir().unwrap();
    let (image, map) = (directory.path().join("image"), directory.path().join("map"));
    std::fs::write(&image, b"image sentinel").unwrap();
    std::fs::write(&map, b"map sentinel").unwrap();
    let log = Log::default();
    let transaction = OutputTransaction::default();
    write_artifact(&image, b"image 2", staged(&transaction)).unwrap();
    write_artifact(&map, b"map 2", &transaction).unwrap();
    record_sidecar(&transaction, &log, "a", directory.path().join("proof-a"));
    record_sidecar(&transaction, &log, "b", directory.path().join("proof-b"));
    transaction.publish().unwrap();
    assert_eq!(std::fs::read(&image).unwrap(), b"image 2");
    assert!(directory.path().join("proof-b").exists());
    transaction.rollback().unwrap();
    assert_eq!(
        *log.lock().unwrap(),
        ["record a", "record b", "retract b", "retract a"]
    );
    assert_eq!(std::fs::read(&image).unwrap(), b"image sentinel");
    assert_eq!(std::fs::read(&map).unwrap(), b"map sentinel");
    assert_eq!(names(directory.path()), ["image", "map"]);
    // Repetition is idempotent and runs nothing again.
    transaction.rollback().unwrap();
    assert_eq!(log.lock().unwrap().len(), 4);

    // The next generation succeeds over the restored sentinels.
    let next = OutputTransaction::default();
    write_artifact(&image, b"image 3", staged(&next)).unwrap();
    write_artifact(&map, b"map 3", &next).unwrap();
    record_sidecar(&next, &log, "c", directory.path().join("proof-c"));
    next.commit().unwrap();
    for aside in next.take_superseded() {
        std::fs::remove_file(aside).unwrap();
    }
    assert_eq!(std::fs::read(&image).unwrap(), b"image 3");
    assert_eq!(std::fs::read(&map).unwrap(), b"map 3");
    assert_eq!(names(directory.path()), ["image", "map", "proof-c"]);
    assert_eq!(log.lock().unwrap().last().unwrap(), "record c");
}

#[test]
fn failure_between_sibling_renames_runs_no_record_and_restores_both() {
    let directory = tempfile::tempdir().unwrap();
    let (image, map) = (directory.path().join("image"), directory.path().join("map"));
    std::fs::write(&image, b"image sentinel").unwrap();
    std::fs::write(&map, b"map sentinel").unwrap();
    let log = Log::default();
    let transaction = OutputTransaction::default();
    write_artifact(&image, b"image 2", staged(&transaction)).unwrap();
    write_artifact(&map, b"map 2", &transaction).unwrap();
    record_sidecar(&transaction, &log, "a", directory.path().join("proof"));
    // Inject a failure at the second rename: the first is already in place.
    std::fs::remove_file(transaction.resolve(&map)).unwrap();
    assert!(transaction.publish().is_err());
    assert_eq!(std::fs::read(&image).unwrap(), b"image 2");
    assert!(log.lock().unwrap().is_empty());
    // Commit cannot certify the half-published generation.
    assert!(transaction.commit().is_err());
    transaction.rollback().unwrap();
    assert!(log.lock().unwrap().is_empty());
    assert_eq!(std::fs::read(&image).unwrap(), b"image sentinel");
    assert_eq!(std::fs::read(&map).unwrap(), b"map sentinel");
    assert_eq!(names(directory.path()), ["image", "map"]);
}

#[test]
fn dropping_a_published_open_transaction_retracts_its_records() {
    let directory = tempfile::tempdir().unwrap();
    let image = directory.path().join("image");
    std::fs::write(&image, b"image sentinel").unwrap();
    let log = Log::default();
    {
        let transaction = OutputTransaction::default();
        write_artifact(&image, b"image 2", staged(&transaction)).unwrap();
        record_sidecar(&transaction, &log, "a", directory.path().join("proof"));
        transaction.publish().unwrap();
    }
    assert_eq!(*log.lock().unwrap(), ["record a", "retract a"]);
    assert_eq!(std::fs::read(&image).unwrap(), b"image sentinel");
    assert_eq!(names(directory.path()), ["image"]);
}

#[test]
fn records_registered_after_a_publish_run_at_commit_and_are_never_retracted() {
    let directory = tempfile::tempdir().unwrap();
    let image = directory.path().join("image");
    let log = Log::default();
    let transaction = OutputTransaction::default();
    write_artifact(&image, b"image", staged(&transaction)).unwrap();
    record_sidecar(&transaction, &log, "a", directory.path().join("proof-a"));
    transaction.publish().unwrap();
    record_sidecar(&transaction, &log, "b", directory.path().join("proof-b"));
    transaction.commit().unwrap();
    assert!(transaction.rollback().is_err());
    assert_eq!(*log.lock().unwrap(), ["record a", "record b"]);
    assert_eq!(names(directory.path()), ["image", "proof-a", "proof-b"]);
}
