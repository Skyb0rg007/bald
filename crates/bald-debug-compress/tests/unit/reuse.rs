use super::Cache;
use bald_env::CacheMode;
use bald_input_cache_state::{CacheHandles, open_for_output};
use bald_input_storage::LinkStorage;
use bald_relink_reuse::Session;
use std::path::Path;
use std::sync::OnceLock;

fn open(path: &Path) -> Cache<'static> {
    let storage = LinkStorage::new();
    let session = open_for_output(
        &storage,
        &CacheMode::Path(path.join("cache")),
        &path.join("out"),
        1,
        1,
        1,
        true,
    )
    .unwrap();
    Cache {
        configuration: None,
        minimum: 0,
        session: OnceLock::from(Session::open_proven(
            CacheHandles::new(Some(&session)).recorder().read(),
            "compression-test",
        )),
        stats: false,
    }
}
fn payload(len: usize) -> Vec<u8> {
    (0..len).map(|i| ((i / 31 + i / 251) % 193) as u8).collect()
}
#[test]
fn cached_shards_match_uncached_streams_across_boundaries_and_levels() {
    let temp = tempfile::tempdir().unwrap();
    for len in [0, 1, (1 << 20) - 1, 1 << 20, (1 << 20) + 1, (3 << 20) + 19] {
        let data = payload(len);
        for warm in [false, true] {
            let cache = open(temp.path());
            if warm {
                assert!(cache.session.get().unwrap().as_ref().unwrap().warm);
            }
            for level in [0, 1, 6, 9] {
                let cached = cache.zlib(&data, level);
                assert_eq!(cached, crate::zlib(&data, level));
                assert_eq!(
                    miniz_oxide::inflate::decompress_to_vec_zlib(&cached).unwrap(),
                    data
                );
            }
            let cached = cache.zstd(&data);
            assert_eq!(cached, crate::zstd(&data));
        }
    }
}
#[test]
fn edits_growth_shrinkage_and_algorithm_switches_preserve_streams() {
    let temp = tempfile::tempdir().unwrap();
    let mut data = payload((3 << 20) + 41);
    for step in 0..6 {
        match step {
            1 => data[(1 << 20) + 3] ^= 0x55,
            2 => data.extend(payload(1 << 20)),
            3 => data.truncate(1 << 20),
            4 => data.clear(),
            5 => data.extend(payload((2 << 20) + 17)),
            _ => {}
        }
        let cache = open(temp.path());
        for level in [1, 6, 9] {
            assert_eq!(cache.zlib(&data, level), crate::zlib(&data, level));
        }
        assert_eq!(cache.zstd(&data), crate::zstd(&data));
    }
}

#[test]
fn repeated_edits_keep_only_the_current_compression_payloads() {
    let temp = tempfile::tempdir().unwrap();
    let mut data = payload((1 << 20) + 113);
    let mut keys = Vec::new();
    for step in 0..12 {
        data[17] = step;
        let cache = open(temp.path());
        let session = cache.session.get().unwrap().as_ref().unwrap();
        if let Some((&current, discarded)) = keys.split_last() {
            assert!(
                session.retained(current).is_some()
                    || session.retained(Cache::reference_key(current)).is_some()
            );
            for &key in discarded {
                assert!(session.retained(key).is_none());
                assert!(session.retained(Cache::reference_key(key)).is_none());
            }
        }
        keys.push(Cache::zstd_key(&data[..crate::SHARD]));
        let stream = cache.zstd(&data);
        assert_eq!(stream, crate::zstd(&data));
        drop(cache);
        let bytes = std::fs::metadata(temp.path().join("cache.compression-test-reuse"))
            .unwrap()
            .len();
        // The indexed store may append between compactions. Bound physical
        // history too, allowing index/footer overhead without fixing its ABI.
        assert!(
            bytes <= 2 * (stream.len() as u64 + 256),
            "step {step}: cache grew to {bytes} bytes"
        );
    }
}

#[test]
fn small_sections_do_not_open_a_persistent_store() {
    let temp = tempfile::tempdir().unwrap();
    let storage = LinkStorage::new();
    let session = open_for_output(
        &storage,
        &CacheMode::Path(temp.path().join("cache")),
        &temp.path().join("out"),
        1,
        1,
        1,
        true,
    )
    .unwrap();
    let cache = Cache::new(
        CacheHandles::new(Some(&session)).recorder().read(),
        false,
        "small",
        true,
    );
    let data = payload(4096);
    assert_eq!(cache.zlib(&data, 6), crate::zlib(&data, 6));
    assert_eq!(cache.zstd(&data), crate::zstd(&data));
    assert!(cache.session.get().is_none());
    drop(cache);
    assert!(!temp.path().join("cache.small-reuse").exists());
}
