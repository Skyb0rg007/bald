//! F162: simultaneous aliases must claim independent working directory entries.
#[cfg(unix)]
#[test]
fn barrier_controlled_alias_claims_survive_failure_and_publication() {
    use bald_output_stage::staging::Staging;
    use std::os::unix::fs::symlink;
    use std::sync::{Arc, Barrier};

    let directory = tempfile::tempdir().unwrap();
    let alias = directory.path().join("alias");
    symlink(directory.path(), &alias).unwrap();
    let output = directory.path().join("out");
    std::fs::write(directory.path().join("unrelated"), b"keep").unwrap();
    for round in 0..8 {
        let barrier = Arc::new(Barrier::new(8));
        let claims = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|index| {
                    let barrier = barrier.clone();
                    let path = if index % 2 == 0 {
                        output.clone()
                    } else {
                        alias.join("out")
                    };
                    scope.spawn(move || {
                        let staging = Staging::default();
                        barrier.wait();
                        let working = staging.working_path(&path).unwrap();
                        assert_eq!(working.parent(), path.parent());
                        assert_eq!(staging.working_path(&path).unwrap(), working);
                        staging.clear_leftovers(&path, &working);
                        std::fs::write(&working, [index]).unwrap();
                        barrier.wait();
                        // Fail one claimant while all others still own their bytes.
                        if index == 0 {
                            std::fs::remove_file(&working).unwrap();
                        }
                        barrier.wait();
                        if index != 0 {
                            assert_eq!(std::fs::read(&working).unwrap(), [index]);
                        }
                        let canonical = std::fs::canonicalize(working.parent().unwrap())
                            .unwrap()
                            .join(working.file_name().unwrap());
                        if index == 1 {
                            let previous = bald_output_stage::publish(&working, &path).unwrap();
                            if let Some(previous) = previous {
                                std::fs::remove_file(previous).unwrap();
                            }
                        } else if index != 0 {
                            std::fs::remove_file(&working).unwrap();
                        }
                        barrier.wait();
                        (staging, canonical)
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().unwrap())
                .collect::<Vec<_>>()
        });
        let mut keys: Vec<_> = claims.iter().map(|(_, key)| key).collect();
        keys.sort();
        keys.dedup();
        assert_eq!(keys.len(), 8, "round {round}");
        assert_eq!(std::fs::read(&output).unwrap(), [1]);
        drop(claims);
        let retry = Staging::default();
        assert_eq!(
            retry.working_path(&output).unwrap(),
            bald_output_stage::working_path_of(&output, std::process::id()).unwrap()
        );
        assert_eq!(
            std::fs::read(directory.path().join("unrelated")).unwrap(),
            b"keep"
        );
    }
}
