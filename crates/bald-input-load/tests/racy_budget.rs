//! A budgeted consumer keeps racy identities untrusted without unusable hashes.
use bald_env::CacheMode;
use bald_input_cache_state::{CacheHandles, open_for_output};
use bald_input_fingerprint::{UNKNOWN_CONTENT_HASH, probe_hash};
use bald_input_load::{InputContext, mmap_input_meta};
use bald_input_storage::LinkStorage;

#[test]
fn racy_hash_budget_preserves_boundary_digests_and_untrusted_keys() {
    let dir = tempfile::tempdir().unwrap();
    let storage = LinkStorage::new();
    let session = open_for_output(
        &storage,
        &CacheMode::Path(dir.path().join("cache")),
        &dir.path().join("out"),
        1,
        2,
        0,
        true,
    );
    let handles = CacheHandles::new(session.as_ref());
    let context = InputContext::new(&storage, handles.recorder(), false, false, None);
    for limit in [None, Some(4096)] {
        if let Some(limit) = limit {
            context.set_racy_hash_limit(limit);
        }
        for len in [4095, 4096, 4097, 300_000] {
            // Retry if scheduling took us outside the filesystem's racy window.
            let mut checked = false;
            for attempt in 0..10 {
                let path = dir.path().join(format!("{limit:?}-{len}-{attempt}"));
                let bytes = vec![42; len];
                std::fs::write(&path, &bytes).unwrap();
                let (data, time) = mmap_input_meta(&context, &path).unwrap();
                if !time.racy {
                    continue;
                }
                assert_eq!(data, bytes);
                let note = handles.recorder().read().recorded_inputs().pop().unwrap();
                assert!(note.racy);
                assert_eq!(note.size, len as u64);
                if note.stable && !limit.is_some_and(|n| len as u64 > n) {
                    assert!(
                        note.content_hash.is_none(),
                        "private reads may hash at persistence"
                    );
                } else {
                    assert_eq!(
                        note.content_hash
                            .unwrap_or_else(|| panic!("missing racy digest")),
                        if limit.is_some_and(|n| len as u64 > n) {
                            UNKNOWN_CONTENT_HASH
                        } else {
                            probe_hash(&bytes)
                        }
                    );
                }
                checked = true;
                break;
            }
            assert!(checked, "could not exercise a racy read");
        }
    }
}
