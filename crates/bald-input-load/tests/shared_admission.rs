#![cfg(not(windows))]

use bald_input_cache_state::CacheHandles;
use bald_input_load::InputContext;
#[cfg(target_os = "linux")]
use bald_input_load::mmap_host_input;
use bald_input_load::shared::read_raw;
use bald_input_storage::LinkStorage;
use std::fs::File;
use std::io::Write as _;
use std::path::Path;

fn context(storage: &LinkStorage) -> InputContext<'_> {
    let handles = CacheHandles::new(None);
    InputContext::new(storage, handles.recorder(), true, false, None)
}

fn input(path: &Path, bytes: &[u8], size: u64) -> File {
    let mut file = File::create(path).unwrap();
    file.set_len(size).unwrap();
    file.write_all(bytes).unwrap();
    file
}

#[cfg(target_os = "linux")]
#[test]
fn admission_and_full_loading_share_one_generation_across_threads_and_aliases() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("input");
    let file = input(&path, b"input", 1 << 20);
    let alias = dir.path().join("alias");
    std::fs::hard_link(&path, &alias).unwrap();
    for raw_first in [false, true] {
        file.set_len(1 << 20).unwrap();
        let storage = LinkStorage::new();
        let context = context(&storage);
        let pointers = std::thread::scope(|scope| {
            let jobs: Vec<_> = (0..16)
                .map(|_| {
                    scope.spawn(|| {
                        let bytes = if raw_first {
                            read_raw(&context, &path)
                        } else {
                            mmap_host_input(&context, &path)
                        }
                        .unwrap();
                        assert_eq!(&bytes[..5], b"input");
                        bytes.as_ptr() as usize
                    })
                })
                .collect();
            jobs.into_iter()
                .map(|j| j.join().unwrap())
                .collect::<Vec<_>>()
        });
        assert!(pointers.iter().all(|&p| p == pointers[0]));
        if raw_first {
            assert!(context.dependencies().is_empty());
        } else {
            assert_eq!(
                context.dependencies().as_slice(),
                std::slice::from_ref(&path)
            );
        }
        let normal = mmap_host_input(&context, &path).unwrap();
        assert_eq!(normal.as_ptr() as usize, pointers[0]);
        assert_eq!(
            read_raw(&context, &alias).unwrap().as_ptr(),
            normal.as_ptr()
        );
        assert_eq!(
            context.dependencies().as_slice(),
            std::slice::from_ref(&path)
        );
        assert_eq!(
            mmap_host_input(&context, &alias).unwrap().as_ptr(),
            normal.as_ptr()
        );
        assert_eq!(context.dependencies(), [path.clone(), alias.clone()]);
        // A changed size is a new opened generation; the old map remains owned.
        file.set_len(2 << 20).unwrap();
        let grown = read_raw(&context, &path).unwrap();
        assert_eq!(grown.len(), 2 << 20);
        assert_ne!(grown.as_ptr(), normal.as_ptr());
        assert_eq!(
            mmap_host_input(&context, &path).unwrap().as_ptr(),
            grown.as_ptr()
        );
        let other = dir.path().join("other");
        input(&other, b"other", 2 << 20);
        let distinct = read_raw(&context, &other).unwrap();
        assert_ne!(distinct.as_ptr(), grown.as_ptr());
        assert_eq!(&distinct[..5], b"other");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn atomic_replacement_with_the_same_length_and_mtime_is_a_new_generation() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("input");
    let original = input(&path, b"before", 1 << 20);
    let modified = original.metadata().unwrap().modified().unwrap();
    let storage = LinkStorage::new();
    let context = context(&storage);
    let before = read_raw(&context, &path).unwrap();
    let replacement = dir.path().join("replacement");
    input(&replacement, b"after!", 1 << 20)
        .set_modified(modified)
        .unwrap();
    std::fs::rename(replacement, &path).unwrap();
    let after = mmap_host_input(&context, &path).unwrap();
    assert_ne!(before.as_ptr(), after.as_ptr());
    assert_eq!(&before[..6], b"before");
    assert_eq!(&after[..6], b"after!");
    assert_eq!(read_raw(&context, &path).unwrap().as_ptr(), after.as_ptr());
}

#[test]
fn raw_admission_preserves_bytes_and_ignores_remapping_and_dependency_recording() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("input");
    let mut bytes = vec![0u8; 1024];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x02\x01");
    std::fs::write(&path, &bytes).unwrap();
    let storage = LinkStorage::new();
    let handles = CacheHandles::new(None);
    let missing = dir.path().join("missing");
    let context = InputContext::new(
        &storage,
        handles.recorder(),
        true,
        false,
        Some(Box::new(move |_, _| Some(missing.clone()))),
    );
    assert_eq!(read_raw(&context, &path).unwrap(), bytes);
    assert!(context.dependencies().is_empty());
}

#[test]
fn a_failed_raw_open_does_not_poison_a_later_read() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("input");
    let storage = LinkStorage::new();
    let context = context(&storage);
    assert!(read_raw(&context, &path).is_err());
    input(&path, b"present", 1 << 20);
    assert_eq!(&read_raw(&context, &path).unwrap()[..7], b"present");
}
