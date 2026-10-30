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

#[cfg(target_os = "linux")]
#[test]
fn small_raw_aliases_share_without_reusing_normal_input_bytes() {
    for size in [1, 8192, (64 << 10) - 1] {
        for normal_first in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("input");
            input(&path, b"i", size);
            let alias = dir.path().join("alias");
            std::fs::hard_link(&path, &alias).unwrap();
            let storage = LinkStorage::new();
            let context = context(&storage);
            let before = normal_first.then(|| mmap_host_input(&context, &path).unwrap());
            let pointers = std::thread::scope(|scope| {
                let jobs: Vec<_> = (0..16)
                    .map(|index| {
                        let context = &context;
                        let path = if index % 2 == 0 { &path } else { &alias };
                        scope.spawn(move || {
                            let bytes = read_raw(context, path).unwrap();
                            assert_eq!(bytes.len(), size as usize);
                            assert_eq!(bytes[0], b'i');
                            bytes.as_ptr() as usize
                        })
                    })
                    .collect();
                jobs.into_iter()
                    .map(|job| job.join().unwrap())
                    .collect::<Vec<_>>()
            });
            assert!(pointers.iter().all(|&ptr| ptr == pointers[0]));
            assert_eq!(context.dependencies().len(), usize::from(normal_first));
            let normal = before.unwrap_or_else(|| mmap_host_input(&context, &path).unwrap());
            assert_ne!(normal.as_ptr() as usize, pointers[0]);
            assert_eq!(normal[0], b'i');
            let normal_alias = mmap_host_input(&context, &alias).unwrap();
            assert_ne!(normal_alias.as_ptr() as usize, pointers[0]);
            assert_eq!(context.dependencies(), [path, alias]);
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn small_raw_generation_changes_preserve_private_normal_bytes() {
    use std::os::unix::fs::FileExt as _;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("input");
    let original = input(&path, b"before", 8192);
    let modified = original.metadata().unwrap().modified().unwrap();
    let storage = LinkStorage::new();
    let context = context(&storage);
    let raw = read_raw(&context, &path).unwrap();
    let (normal, _) =
        bald_input_load::mmap_input_meta_mode(&context, &path, true, true, 0).unwrap();
    // Advance the filesystem ctime tick before restoring the old mtime.
    std::thread::sleep(std::time::Duration::from_millis(20));
    original.write_all_at(b"edited", 0).unwrap();
    original.set_modified(modified).unwrap();
    let edited = read_raw(&context, &path).unwrap();
    assert_ne!(edited.as_ptr(), raw.as_ptr());
    assert_eq!(&edited[..6], b"edited");
    assert_eq!(&normal[..6], b"before");
    assert_eq!(read_raw(&context, &path).unwrap().as_ptr(), edited.as_ptr());
    let replacement = dir.path().join("replacement");
    input(&replacement, b"after!", 8192)
        .set_modified(modified)
        .unwrap();
    std::fs::rename(replacement, &path).unwrap();
    let after = read_raw(&context, &path).unwrap();
    assert_ne!(after.as_ptr(), edited.as_ptr());
    assert_eq!(&edited[..6], b"edited");
    assert_eq!(&after[..6], b"after!");
    assert_eq!(read_raw(&context, &path).unwrap().as_ptr(), after.as_ptr());
    File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(8193)
        .unwrap();
    let grown = read_raw(&context, &path).unwrap();
    assert_eq!(grown.len(), 8193);
    assert_ne!(grown.as_ptr(), after.as_ptr());
}

#[cfg(target_os = "linux")]
#[test]
fn small_raw_sharing_cannot_supply_transcoded_bytes_or_input_notes() {
    use bald_env::CacheMode;
    use bald_input_cache_state::open_for_output;
    use bald_input_load::mmap_input_meta;
    // A valid BE ELF64 relocatable with one null section.
    let mut bytes = vec![0u8; 128];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x02\x01");
    bytes[16..18].copy_from_slice(&1u16.to_be_bytes());
    bytes[18..20].copy_from_slice(&22u16.to_be_bytes());
    bytes[20..24].copy_from_slice(&1u32.to_be_bytes());
    bytes[40..48].copy_from_slice(&64u64.to_be_bytes());
    bytes[52..54].copy_from_slice(&64u16.to_be_bytes());
    bytes[58..60].copy_from_slice(&64u16.to_be_bytes());
    bytes[60..62].copy_from_slice(&1u16.to_be_bytes());
    for raw_first in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("input");
        std::fs::write(&path, &bytes).unwrap();
        let storage = LinkStorage::new();
        let mode = CacheMode::Path(dir.path().join("cache"));
        let session = open_for_output(&storage, &mode, &dir.path().join("out"), 1, 2, 0, false);
        let handles = CacheHandles::new(session.as_ref());
        let context = InputContext::new(&storage, handles.recorder(), true, false, None);
        let before = raw_first.then(|| read_raw(&context, &path).unwrap());
        assert!(context.dependencies().is_empty());
        assert!(context.cache_read().recorded_inputs().is_empty());
        let (normal, _) = mmap_input_meta(&context, &path).unwrap();
        assert_eq!(normal[bald_elf_types::EI_DATA], bald_elf_types::ELFDATA2LSB);
        assert_eq!(
            normal[bald_elf_types::EI_TRANSCODED_MSB],
            bald_elf_types::ELFDATA2MSB
        );
        assert_eq!(&normal[16..18], &1u16.to_le_bytes());
        let raw = read_raw(&context, &path).unwrap();
        assert_eq!(raw, bytes);
        assert_ne!(raw.as_ptr(), normal.as_ptr());
        assert_eq!(read_raw(&context, &path).unwrap().as_ptr(), raw.as_ptr());
        if let Some(before) = before {
            assert_eq!(before.as_ptr(), raw.as_ptr());
        }
        let notes = context.cache_read().recorded_inputs();
        assert_eq!(notes.len(), 1);
        assert!(notes[0].stable);
        assert_eq!(
            context.dependencies().as_slice(),
            std::slice::from_ref(&path)
        );
    }
}
