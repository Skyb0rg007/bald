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
