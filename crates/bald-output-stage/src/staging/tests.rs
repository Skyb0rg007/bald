use super::*;

#[cfg(unix)]
#[test]
fn working_claims_resolve_aliases_but_keep_the_callers_path_spelling() {
    use std::os::unix::fs::symlink;

    let directory = tempfile::tempdir().unwrap();
    let alias = directory.path().join("alias");
    symlink(directory.path(), &alias).unwrap();
    let path = alias.join("out");
    let staging = Staging::default();
    let working = staging.working_path(&path).unwrap();
    assert_eq!(working.parent(), Some(alias.as_path()));
    assert_eq!(staging.working_path(&path).unwrap(), working);
    assert_eq!(
        staging.claimed_path(&path).unwrap(),
        std::fs::canonicalize(directory.path()).unwrap().join("out")
    );
    drop(staging);
    let next = Staging::default();
    assert_eq!(next.working_path(&path).unwrap(), working);
}

#[test]
fn concurrent_links_of_one_output_get_their_own_working_files() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("out");
    let (first, second) = (Staging::default(), Staging::default());
    let a = first.working_path(&path).unwrap();
    let b = second.working_path(&path).unwrap();
    assert_ne!(a, b);
    assert_eq!(first.working_path(&path).unwrap(), a);
    let pid = std::process::id();
    assert_eq!(b, directory.path().join(format!(".out.bald-{pid}-1")));

    // Each link resolves only its own staged outputs.
    first.stage(&path, &a);
    assert_eq!(first.resolve(&path), a.as_path());
    assert_eq!(second.resolve(&path), path.as_path());
    second.reuse_in_place_only_when_unused();
    assert!(second.0.only_when_unused.load(Ordering::Relaxed));
    assert!(!first.0.only_when_unused.load(Ordering::Relaxed));

    // A finished link releases its name for the next one.
    drop(first);
    let third = Staging::default();
    assert_eq!(third.working_path(&path).unwrap(), a);
}

#[cfg(unix)]
#[test]
fn barrier_claims_survive_aliases_failed_claimants_and_clones() {
    let directory = tempfile::tempdir().unwrap();
    let alias = directory.path().join("alias");
    std::os::unix::fs::symlink(directory.path(), &alias).unwrap();
    let barrier = std::sync::Barrier::new(8);
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..8)
            .map(|i| {
                let barrier = &barrier;
                let parent = if i % 2 == 0 {
                    directory.path().to_owned()
                } else {
                    alias.clone()
                };
                scope.spawn(move || {
                    let staging = Staging::default();
                    let path = parent.join("out");
                    let working = staging.working_path(&path).unwrap();
                    assert_eq!(working.parent(), Some(parent.as_path()));
                    barrier.wait(); // All claims must coexist, including unwritten/failed ones.
                    (staging, working.file_name().unwrap().to_owned())
                })
            })
            .collect();
        let held: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let names: std::collections::HashSet<_> = held.iter().map(|(_, name)| name).collect();
        assert_eq!(names.len(), 8);
        let survivor = held[0].0.clone();
        let name = held[0].1.clone();
        drop(held);
        let next = Staging::default();
        let working = next.working_path(&directory.path().join("out")).unwrap();
        assert_ne!(working.file_name().unwrap(), name);
        drop(next);
        drop(survivor);
    });
    let next = Staging::default();
    let path = directory.path().join("out");
    assert_eq!(
        next.working_path(&path).unwrap(),
        crate::working_path_of(&path, std::process::id()).unwrap()
    );
}
