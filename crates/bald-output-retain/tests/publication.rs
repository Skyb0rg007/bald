#![cfg(target_os = "linux")]
use bald_input_cache_state::{CacheHandles, open_for_output, published_seal};
use bald_output_retain::{path_beside, published, restore, retain_sealed};
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

#[test]
fn retain_the_published_generation_or_decline_a_conflicting_writer() {
    for edit in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let output = dir.path().join("bin");
        let cache = dir.path().join("cache");
        let peer = dir.path().join("uplift");
        std::fs::write(&output, b"original").unwrap();
        std::fs::set_permissions(&output, std::fs::Permissions::from_mode(0o751)).unwrap();
        let original = std::fs::metadata(&output).unwrap();
        let expected = bald_input_name::metadata_identity(&original);
        let storage = bald_input_storage::LinkStorage::new();
        let mode = bald_env::CacheMode::Path(cache.clone());
        let session = open_for_output(&storage, &mode, &output, 1, 1, 0, false).unwrap();
        let commit = CacheHandles::new(Some(&session)).commit();
        let snapshot = published(commit, true);
        let method = snapshot.as_ref().map(|s| s.method());
        let seal = published_seal(commit.read(), &output);
        assert!(!path_beside(&cache).exists());
        std::fs::hard_link(&output, &peer).unwrap();
        if edit {
            std::fs::write(&peer, b"modified").unwrap();
            std::fs::File::open(&peer).unwrap().set_modified(original.modified().unwrap()).unwrap();
        }
        retain_sealed(&output, &cache, seal, &[], snapshot);
        std::fs::remove_file(&output).unwrap();
        let kept = restore(&output, &cache, expected);
        match method {
            Some("read lease") => assert_eq!(kept, !edit),
            Some("reflink") => assert!(kept),
            _ => {} // The metadata or content-seal fallback can decline.
        }
        if kept {
            assert_eq!(std::fs::read(&output).unwrap(), b"original");
            assert_eq!(std::fs::metadata(&output).unwrap().permissions().mode() & 0o777, 0o751);
        }
        if edit {
            assert_eq!(std::fs::read(&peer).unwrap(), b"modified");
        }
    }
}

/// A rustc link's output without a content seal is cloned, or else copied,
/// under a read lease, over the output before it once cargo has dropped that
/// file's names.
#[test]
fn a_large_snapshot_writes_over_the_previous_output() {
    let dir = tempfile::tempdir().unwrap();
    let (output, cache) = (dir.path().join("bin"), dir.path().join("cache"));
    let kept = path_beside(&cache);
    let spare = std::path::PathBuf::from(format!("{}.spare", kept.display()));
    let link = |byte: u8| {
        // As cargo does: the old output's names go, a new file is published.
        let _ = std::fs::remove_file(&output);
        std::fs::write(&output, vec![byte; (64 << 20) + 4096]).unwrap();
        let storage = bald_input_storage::LinkStorage::new();
        let mode = bald_env::CacheMode::Path(cache.clone());
        let session = open_for_output(&storage, &mode, &output, 1, 1, 0, false).unwrap();
        let commit = CacheHandles::new(Some(&session)).commit();
        let snapshot = published(commit, true);
        let leased = snapshot.as_ref().is_some_and(|s| s.method() == "read lease");
        retain_sealed(&output, &cache, published_seal(commit.read(), &output), &[], snapshot);
        leased.then(|| std::fs::metadata(&output).unwrap().ino())
    };
    let Some(first) = link(1) else { return }; // No read lease here.
    assert_eq!(std::fs::metadata(&spare).unwrap().ino(), first);
    // Closed again at once: an open old output is never written over.
    let (probe, source) =
        (std::fs::File::create(dir.path().join("probe")).unwrap(), std::fs::File::open(&output).unwrap());
    // SAFETY: FICLONE takes two live descriptors and no pointers.
    let clones = unsafe { libc::ioctl(probe.as_raw_fd(), libc::FICLONE, source.as_raw_fd()) } == 0;
    drop((probe, source));
    let second = link(2).unwrap();
    // A clone costs nothing; only without one is the old file written over.
    assert!(clones || std::fs::metadata(&kept).unwrap().ino() == first);
    assert!(std::fs::read(&kept).unwrap().iter().all(|&b| b == 2));
    assert_eq!(std::fs::metadata(&spare).unwrap().ino(), second);
}
