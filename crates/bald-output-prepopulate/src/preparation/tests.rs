use super::LayoutPrepopulate;
use crate::{Prepared, prepopulate_supported_on_file_system};
use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::sync::mpsc;

#[test]
fn abandonment_joins_startup_before_restoring_existing_or_removing_fresh_output() {
    for existing in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        if !prepopulate_supported_on_file_system(&fs::File::open(directory.path()).unwrap()) {
            continue;
        }
        let path = directory.path().join("out");
        let bytes = vec![0xa5; 8192];
        let inode = if existing {
            fs::write(&path, &bytes).unwrap();
            fs::set_permissions(
                &path,
                fs::Permissions::from_mode(bald_output_stage::output_mode(true)),
            )
            .unwrap();
            Some(fs::metadata(&path).unwrap().ino())
        } else {
            None
        };
        let staging = bald_output_stage::staging::Staging::default();
        let working = staging.working_path(&path).unwrap();
        let (entered, observed) = mpsc::channel();
        let (release, blocked) = mpsc::channel();
        let start_path = path.clone();
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(2)
            .build()
            .unwrap();
        let pending = pool.install(|| {
            LayoutPrepopulate::spawn(move || {
                let value = Prepared::start_deferred(&staging, &start_path, (8192, 8192), 1, false);
                entered.send(()).unwrap();
                blocked.recv().unwrap();
                value
            })
        });
        observed.recv().unwrap();
        assert!(working.exists());
        assert!(!path.exists());
        let (dropping, started) = mpsc::channel();
        let (done, finished) = mpsc::channel();
        let handle = std::thread::spawn(move || {
            dropping.send(()).unwrap();
            drop(pending);
            done.send(()).unwrap();
        });
        started.recv().unwrap();
        assert!(matches!(
            finished.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));
        release.send(()).unwrap();
        handle.join().unwrap();
        finished.recv().unwrap();
        assert!(!working.exists());
        if let Some(inode) = inode {
            assert_eq!(fs::metadata(&path).unwrap().ino(), inode);
            assert_eq!(fs::read(&path).unwrap(), bytes);
        } else {
            assert!(!path.exists());
        }
    }
}

#[test]
fn unsupported_error_and_panic_results_are_joined_and_propagated() {
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(2)
        .build()
        .unwrap();
    assert!(
        pool.install(|| LayoutPrepopulate::spawn(|| Ok(None)))
            .resolve()
            .unwrap()
            .is_none()
    );
    let failed =
        pool.install(|| LayoutPrepopulate::spawn(|| Err(anyhow::anyhow!("start failure"))));
    assert!(
        failed
            .resolve()
            .err()
            .unwrap()
            .to_string()
            .contains("start failure")
    );
    let panicked = pool.install(|| LayoutPrepopulate::spawn(|| panic!("injected startup panic")));
    assert!(
        panicked
            .resolve()
            .err()
            .unwrap()
            .to_string()
            .contains("panicked")
    );
}

#[test]
fn one_worker_background_request_uses_synchronous_fallback() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("out");
    let transaction = bald_output_io::OutputTransaction::default();
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(1)
        .build()
        .unwrap();
    let prepared = pool
        .install(|| {
            LayoutPrepopulate::start_background(
                transaction.staging(),
                &path,
                (8192, 8192),
                1,
                false,
                true,
            )
        })
        .unwrap();
    drop(prepared);
    assert!(!path.exists());
}
