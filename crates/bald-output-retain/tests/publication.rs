#![cfg(target_os = "linux")]
use bald_input_cache_state::{CacheHandles, open_for_output, published_seal};
use bald_output_retain::{path_beside, published, restore, retain_sealed};
use std::os::unix::fs::PermissionsExt as _;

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
