use bald_cache_metadata_types::ArgumentIdentity;
use bald_input_cache_io::namespace::bind;
use std::path::Path;

fn keys(path: &Path) -> ArgumentIdentity {
    bind(path, ArgumentIdentity::new(11, 13, 17)).unwrap()
}
fn assert_all_different(left: ArgumentIdentity, right: ArgumentIdentity) {
    assert_ne!(left.args_hash(), right.args_hash());
    assert_ne!(left.rename_args_hash(), right.rename_args_hash());
    assert_ne!(left.churn_args_hash(), right.churn_args_hash());
}
#[test]
fn stable_namespaces_bind_all_three_keys_and_preserve_disabled_churn() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("cache");
    let original = ArgumentIdentity::new(11, 13, 17);
    let bound = keys(&path);
    assert_eq!(bound, keys(&path));
    assert_all_different(original, bound);
    assert_ne!(bound.args_hash(), bound.rename_args_hash());
    assert_ne!(bound.rename_args_hash(), bound.churn_args_hash());
    assert_eq!(
        bind(&path, ArgumentIdentity::new(11, 13, 0))
            .unwrap()
            .churn_args_hash(),
        0
    );
    assert_all_different(bound, keys(&directory.path().join("different")));
    let other = directory.path().join("other");
    std::fs::create_dir(&other).unwrap();
    assert_all_different(bound, keys(&other.join("cache")));
}
#[test]
fn a_missing_parent_cannot_authorize_reuse() {
    let directory = tempfile::tempdir().unwrap();
    assert_eq!(
        bind(
            &directory.path().join("absent/cache"),
            ArgumentIdentity::new(1, 2, 0)
        ),
        None
    );
}
#[test]
fn relative_and_absolute_names_in_the_same_directory_have_the_same_identity() {
    let relative = Path::new("namespace-test-cache");
    assert_eq!(
        keys(relative),
        keys(&std::env::current_dir().unwrap().join(relative))
    );
}
#[cfg(unix)]
#[test]
fn retargeting_a_symlink_parent_changes_every_key() {
    use std::os::unix::fs::symlink;
    let directory = tempfile::tempdir().unwrap();
    let first = directory.path().join("first");
    let second = directory.path().join("second");
    let alias = directory.path().join("alias");
    std::fs::create_dir(&first).unwrap();
    std::fs::create_dir(&second).unwrap();
    symlink(&first, &alias).unwrap();
    let original = keys(&alias.join("cache"));
    assert_eq!(original, keys(&first.join("cache")));
    std::fs::remove_file(&alias).unwrap();
    symlink(&second, &alias).unwrap();
    assert_all_different(original, keys(&alias.join("cache")));
}
#[cfg(unix)]
#[test]
fn native_byte_names_do_not_alias_lossy_unicode() {
    use std::os::unix::ffi::OsStrExt as _;
    let directory = tempfile::tempdir().unwrap();
    assert_all_different(
        keys(
            &directory
                .path()
                .join(std::ffi::OsStr::from_bytes(b"cache\xff")),
        ),
        keys(&directory.path().join("cache\u{fffd}")),
    );
}
