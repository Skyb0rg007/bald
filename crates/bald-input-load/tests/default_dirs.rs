use bald_elf_types::Arch;
use bald_input_cache_state::CacheHandles;
use bald_input_load::InputContext;
use bald_input_storage::LinkStorage;
use std::path::{Path, PathBuf};

#[test]
fn inferred_defaults_respect_explicit_target_and_empty_sysroot() {
    let storage = LinkStorage::new();
    let cache = CacheHandles::new(None);
    let context = InputContext::new(&storage, cache.recorder(), false, false, None)
        .with_default_library_dirs(true, None)
        .with_sysroot(Some(Path::new("")));
    let dirs = context.default_library_dirs(Some(Arch::Aarch64));
    assert!(dirs.contains(&PathBuf::from("/usr/lib/aarch64-linux-gnu")));
    assert!(!dirs.contains(&PathBuf::from("/usr/lib/x86_64-linux-gnu")));
    assert_eq!(
        context.script_input_path(Path::new("input.ld"), Path::new("=/usr/lib/libfoo.so")),
        Path::new("/usr/lib/libfoo.so")
    );
    let context = context.with_default_library_dirs(true, Some(Arch::X86));
    assert!(
        context
            .default_library_dirs(Some(Arch::Aarch64))
            .contains(&PathBuf::from("/usr/lib/i386-linux-gnu"))
    );
    assert!(
        context
            .with_default_library_dirs(false, None)
            .default_library_dirs(Some(Arch::X86))
            .is_empty()
    );
}

#[cfg(unix)]
#[test]
fn sysroot_directory_bytes_remain_native() {
    use std::os::unix::ffi::OsStrExt as _;
    let storage = LinkStorage::new();
    let cache = CacheHandles::new(None);
    let root = Path::new(std::ffi::OsStr::from_bytes(b"/sdk\xff"));
    let context = InputContext::new(&storage, cache.recorder(), false, false, None)
        .with_default_library_dirs(true, Some(Arch::Aarch64))
        .with_sysroot(Some(root));
    assert!(
        context
            .default_library_dirs(None)
            .iter()
            .any(|dir| dir.as_os_str().as_bytes() == b"/sdk\xff/usr/lib/aarch64-linux-gnu")
    );
}

#[test]
fn script_sysroot_markers_follow_personality() {
    let storage = LinkStorage::new();
    let cache = CacheHandles::new(None);
    for lld in [false, true] {
        let context = InputContext::new(&storage, cache.recorder(), false, false, None)
            .with_lld(lld)
            .with_sysroot(Some(Path::new("/sdk")));
        for marker in ["$SYSROOT/lib", "${SYSROOT}/lib", "=/lib"] {
            let expected = if lld && marker.starts_with('$') {
                Path::new(marker)
            } else {
                Path::new("/sdk/lib")
            };
            assert_eq!(context.expand_search_dir(Path::new(marker)), expected);
            assert_eq!(
                context.script_input_path(Path::new("a.ld"), Path::new(marker)),
                expected
            );
        }
    }
}
