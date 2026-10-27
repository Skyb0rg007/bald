use bald_output_io::{OutputTransaction, write_artifact};
use std::sync::{Arc, Mutex};

#[test]
fn rollback_cancels_and_drops_callbacks_and_rejects_later_publication() {
    let transaction = OutputTransaction::default();
    let effects = Arc::new(Mutex::new(Vec::new()));
    let resource = Arc::new(());
    let weak = Arc::downgrade(&resource);
    let output_effects = effects.clone();
    transaction
        .after_publish(
            move || {
                drop(resource);
                output_effects.lock().unwrap().push(1);
            },
            || panic!("an effect that never ran is not retracted"),
        )
        .unwrap();
    transaction.rollback().unwrap();
    assert!(
        weak.upgrade().is_none(),
        "cancellation must release queued resources"
    );
    assert!(transaction.publish().is_err());
    assert!(transaction.commit().is_err());
    transaction.rollback().unwrap();
    let output_effects = effects.clone();
    assert!(
        transaction
            .after_publish(move || output_effects.lock().unwrap().push(2), || {})
            .is_err()
    );
    assert!(effects.lock().unwrap().is_empty());
}

#[test]
fn publish_drains_callbacks_once_and_commit_is_terminal() {
    let directory = tempfile::tempdir().unwrap();
    let output = directory.path().join("image");
    std::fs::write(&output, b"prior").unwrap();
    let transaction = OutputTransaction::default();
    transaction.reuse_in_place_only_when_unused();
    write_artifact(&output, b"new generation", &transaction).unwrap();
    let observations = Arc::new(Mutex::new(Vec::new()));
    let observed = observations.clone();
    let published = output.clone();
    transaction
        .after_publish(
            move || {
                observed
                    .lock()
                    .unwrap()
                    .push(std::fs::read(published).unwrap())
            },
            || panic!("committed effects are not retracted"),
        )
        .unwrap();
    transaction.publish().unwrap();
    transaction.publish().unwrap();
    assert_eq!(
        &*observations.lock().unwrap(),
        &[b"new generation".to_vec()]
    );
    let observed = observations.clone();
    transaction
        .after_publish(
            move || observed.lock().unwrap().push(b"second".to_vec()),
            || panic!("committed effects are not retracted"),
        )
        .unwrap();
    transaction.commit().unwrap();
    assert!(transaction.publish().is_err());
    assert!(transaction.commit().is_err());
    assert!(transaction.rollback().is_err());
    assert!(
        transaction
            .after_publish(|| panic!("ended transaction cannot run this"), || {})
            .is_err()
    );
    assert_eq!(observations.lock().unwrap().len(), 2);
    assert_eq!(std::fs::read(output).unwrap(), b"new generation");
}

#[test]
fn failed_publication_then_rollback_does_not_execute_deferred_effects() {
    let directory = tempfile::tempdir().unwrap();
    let output = directory.path().join("image");
    let transaction = OutputTransaction::default();
    transaction.reuse_in_place_only_when_unused();
    write_artifact(&output, b"unpublished", &transaction).unwrap();
    let working = transaction.resolve(&output).into_owned();
    assert_ne!(working, output);
    std::fs::remove_file(working).unwrap();
    let effects = Arc::new(Mutex::new(0));
    let recorded = effects.clone();
    transaction
        .after_publish(move || *recorded.lock().unwrap() += 1, || {})
        .unwrap();
    assert!(transaction.publish().is_err());
    let _ = transaction.rollback();
    assert!(transaction.publish().is_err());
    assert_eq!(*effects.lock().unwrap(), 0);
    assert!(!output.exists());
    // A new invocation can publish successfully after the failed invocation.
    let next = OutputTransaction::default();
    write_artifact(&output, b"complete", &next).unwrap();
    next.commit().unwrap();
    assert_eq!(std::fs::read(output).unwrap(), b"complete");
}

#[test]
fn terminal_transactions_cannot_modify_existing_or_new_artifacts() {
    for committed in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let existing = directory.path().join("existing");
        let fresh = directory.path().join("fresh");
        std::fs::write(&existing, b"sentinel").unwrap();
        let transaction = OutputTransaction::default();
        if committed {
            transaction.commit().unwrap();
        } else {
            transaction.rollback().unwrap();
        }
        for path in [&existing, &fresh] {
            assert!(write_artifact(path, b"invalid generation", &transaction).is_err());
            assert!(
                bald_output_io::write_file(
                    path,
                    b"invalid",
                    &transaction,
                    bald_output_io::OutputMode::Regular
                )
                .is_err()
            );
        }
        assert_eq!(std::fs::read(existing).unwrap(), b"sentinel");
        assert!(!fresh.exists());
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
        #[cfg(unix)]
        assert!(
            bald_output_io::write_file(
                std::path::Path::new("/dev/null"),
                b"invalid",
                &transaction,
                bald_output_io::OutputMode::Regular
            )
            .is_err()
        );
        assert!(bald_output_io::create_artifact(std::path::Path::new("-"), &transaction).is_err());
    }
}
