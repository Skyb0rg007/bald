#![cfg(unix)]
use bald_output_stage::{aside_path_of, clear_leftovers, publish, staging, working_path_of};
use std::os::unix::fs::MetadataExt as _;

#[test]
fn publishing_swaps_without_replacing_and_resolve_follows_staging() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("out");
    let staging = staging::Staging::default();
    let working = staging.working_path(&path).unwrap();
    let name = format!(".out.bald-{}", std::process::id());
    assert_eq!(working, directory.path().join(name));
    std::fs::write(&path, b"old").unwrap();
    std::fs::write(&working, b"new").unwrap();
    let new_inode = std::fs::metadata(&working).unwrap().ino();

    staging.stage(&path, &working);
    assert_eq!(staging.resolve(&path), working.as_path());
    let previous = publish(&working, &path).unwrap().unwrap();
    staging.unstage(&path);
    assert_eq!(staging.resolve(&path), path.as_path());
    assert_eq!(std::fs::read(&path).unwrap(), b"new");
    assert_eq!(std::fs::metadata(&path).unwrap().ino(), new_inode);
    assert_eq!(std::fs::read(&previous).unwrap(), b"old");

    // Nothing to replace: a plain rename.
    std::fs::remove_file(&previous).unwrap();
    let fresh = directory.path().join("fresh");
    let fresh_working = staging.working_path(&fresh).unwrap();
    std::fs::write(&fresh_working, b"x").unwrap();
    assert!(publish(&fresh_working, &fresh).unwrap().is_none());
    assert!(!fresh_working.exists());
}

#[test]
fn leftovers_of_a_killed_link_are_cleared() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("out");
    // Killed between moving the old output aside and publishing.
    let pid = 4_000_000;
    std::fs::write(aside_path_of(&path, pid).unwrap(), b"old").unwrap();
    std::fs::write(working_path_of(&path, pid).unwrap(), b"torn").unwrap();
    clear_leftovers(&path, pid);
    assert_eq!(std::fs::read(&path).unwrap(), b"old");
    assert!(!working_path_of(&path, pid).unwrap().exists());
    assert!(!aside_path_of(&path, pid).unwrap().exists());
}
