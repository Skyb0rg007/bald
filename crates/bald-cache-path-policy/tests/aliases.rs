#![cfg(unix)]
use bald_cache_path_policy::CachePaths;
use bald_env::CacheMode;
use std::path::Path;

fn check_input(guard: &CachePaths, path: &Path) -> anyhow::Result<()> {
    let (file, _) = guard.open_input(path)?;
    guard.check_opened(path, Some(&file), Some(&file.metadata()?))
}

#[test]
fn aliases_of_a_cache_input_are_refused_before_any_mutation() {
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("record");
    std::fs::write(&cache, b"original object").unwrap();
    let guard = CachePaths::explicit(&CacheMode::Path(cache.clone())).unwrap();
    for hard in [false, true] {
        let alias = dir.path().join(if hard { "hard.o" } else { "sym.o" });
        if hard {
            std::fs::hard_link(&cache, &alias).unwrap();
        } else {
            std::os::unix::fs::symlink(&cache, &alias).unwrap();
        }
        assert!(format!("{:#}", check_input(&guard, &alias).unwrap_err()).contains("BALD_CACHE"));
        assert_eq!(std::fs::read(&alias).unwrap(), b"original object");
    }
}

#[test]
fn aliases_of_derived_side_files_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("record");
    let target = dir.path().join("record.elf-render-reuse");
    std::fs::write(&target, b"original object").unwrap();
    let alias = dir.path().join("alias.o");
    std::os::unix::fs::symlink(&target, &alias).unwrap();
    let guard = CachePaths::explicit(&CacheMode::Path(cache)).unwrap();
    assert!(format!("{:#}", check_input(&guard, &alias).unwrap_err()).contains("BALD_CACHE"));
    assert!(guard.check_declared(&alias).is_err());
    assert_eq!(std::fs::read(&alias).unwrap(), b"original object");
}

#[test]
fn ordinary_input_aliases_and_neighboring_names_remain_usable() {
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("record");
    std::fs::write(&cache, b"cached record").unwrap();
    let input = dir.path().join("recorded.o");
    std::fs::write(&input, b"ordinary object").unwrap();
    let alias = dir.path().join("alias.o");
    std::os::unix::fs::symlink(&input, &alias).unwrap();
    let guard = CachePaths::explicit(&CacheMode::Path(cache)).unwrap();
    check_input(&guard, &input).unwrap();
    check_input(&guard, &alias).unwrap();
    let neighbor = dir.path().join("other");
    std::fs::create_dir(&neighbor).unwrap();
    guard.check(&neighbor.join("record.output")).unwrap();
}

#[test]
fn directory_aliases_are_resolved_only_when_the_basename_matches() {
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("real");
    std::fs::create_dir(&real).unwrap();
    let alias = dir.path().join("alias");
    std::os::unix::fs::symlink(&real, &alias).unwrap();
    let guard = CachePaths::explicit(&CacheMode::Path(alias.join("record"))).unwrap();
    assert!(guard.check(&real.join("record")).is_err());
    assert!(guard.check(&real.join("record.elf-render-reuse")).is_err());
    guard.check(&real.join("ordinary.o")).unwrap();
}

#[test]
fn short_and_shared_prefix_names_keep_full_namespace_checks() {
    let dir = tempfile::tempdir().unwrap();
    for name in ["c", "abc", "abcd", ".cache", "💾cache", "cache.db"] {
        let base = dir.path().join(name);
        let guard = CachePaths::explicit(&CacheMode::Path(base.clone())).unwrap();
        assert!(guard.check(&base).is_err(), "{name}");
        assert!(
            guard
                .check(&dir.path().join(format!("{name}.render")))
                .is_err(),
            "{name}"
        );
        guard.check(&dir.path().join(format!("{name}d.o"))).unwrap();
        guard.check(&dir.path().join("c00000.o")).unwrap();
    }
}

#[test]
fn dangling_declared_outputs_keep_the_cache_namespace_reserved() {
    let dir = tempfile::tempdir().unwrap();
    let guard = CachePaths::explicit(&CacheMode::Path(dir.path().join("record"))).unwrap();
    let output = dir.path().join("out");
    for (target, accepted) in [("missing", true), ("record.elf-render-reuse", false)] {
        std::os::unix::fs::symlink(target, &output).unwrap();
        assert_eq!(guard.check_declared(&output).is_ok(), accepted);
        assert!(output.is_symlink());
        assert!(!output.exists());
        std::fs::remove_file(&output).unwrap();
    }
}

#[test]
fn dangling_output_chains_cannot_alias_reserved_side_files() {
    let dir = tempfile::tempdir().unwrap();
    let guard = CachePaths::explicit(&CacheMode::Path(dir.path().join("record"))).unwrap();
    let middle = dir.path().join("middle");
    let output = dir.path().join("out");
    std::os::unix::fs::symlink("middle", &output).unwrap();
    for (target, accepted) in [("missing", true), ("record.elf-render-reuse", false)] {
        std::os::unix::fs::symlink(target, &middle).unwrap();
        assert_eq!(guard.check_declared(&output).is_ok(), accepted);
        std::fs::remove_file(&middle).unwrap();
    }
}
