use bald_env::CacheMode;
use bald_input_cache_state::{CacheHandles, open_for_output};
use bald_input_storage::LinkStorage;
use bald_layout_sequence::place;
use bald_relink_reuse::{Key, Session};
use std::{path::Path, sync::Arc};

fn session(path: &Path) -> Arc<Session> {
    let storage = LinkStorage::new();
    let cache = open_for_output(
        &storage,
        &CacheMode::Path(path.to_owned()),
        &path.with_extension("out"),
        1,
        1,
        0,
        true,
    )
    .unwrap();
    Session::open_proven(
        CacheHandles::new(Some(&cache)).commit().read(),
        "address-test",
    )
    .unwrap()
}
fn legacy_key(domain: &[u8], start: u64, shape: &[(u64, u64)]) -> [u8; 16] {
    let mut key = Key::default();
    key.bytes(b"layout-sequence-v1");
    key.bytes(domain);
    key.word(start);
    key.word(shape.len() as u64);
    for &(a, s) in shape {
        key.word(a);
        key.word(s);
    }
    key.finish()
}

#[test]
fn legacy_plan_keys_and_payloads_replay_without_rebuilding() {
    let temporary = tempfile::tempdir().unwrap();
    for count in [0, 1, 8, 64] {
        let path = temporary.path().join(format!("cache{count}"));
        let shape = vec![(3, 5); count];
        let domain = b"layout\0\xff";
        let key = legacy_key(domain, 7, &shape);
        let saved = (
            0xbeef,
            (0..count)
                .map(|i| 0x10000 + i as u64 * 13)
                .collect::<Vec<_>>(),
        );
        let bytes: Vec<_> = std::iter::once(saved.0)
            .chain(saved.1.iter().copied())
            .flat_map(u64::to_le_bytes)
            .collect();
        let cold = session(&path);
        cold.record(key, &bytes);
        cold.save();
        let warm = session(&path);
        assert!(warm.warm);
        // Distinctive valid-length payload proves a hit rather than a rebuild.
        assert_eq!(place(Some(&warm), domain, 7, &shape).unwrap(), saved);
        assert_eq!(warm.recorded(key).unwrap().as_ref(), bytes);
        assert_eq!(
            place(Some(&warm), domain, 8, &shape).unwrap(),
            place(None, domain, 8, &shape).unwrap()
        );
        assert_eq!(
            place(Some(&warm), b"other", 7, &shape).unwrap(),
            place(None, b"other", 7, &shape).unwrap()
        );
        let changed = vec![(5, 3); count + 1];
        assert_eq!(
            place(Some(&warm), domain, 7, &changed).unwrap(),
            place(None, domain, 7, &changed).unwrap()
        );
    }
}

#[test]
fn malformed_plan_lengths_rebuild_and_failures_are_not_recorded() {
    let temporary = tempfile::tempdir().unwrap();
    for (i, shape) in [
        vec![(3, 5)],
        vec![(0, 1)],
        vec![(1, u64::MAX)],
        vec![(u64::MAX, 0), (2, 0)],
    ]
    .into_iter()
    .enumerate()
    {
        let path = temporary.path().join(format!("bad{i}"));
        let key = legacy_key(b"test", 3, &shape);
        let cold = session(&path);
        cold.record(key, &[1, 2, 3]);
        cold.save();
        let warm = session(&path);
        assert!(warm.warm);
        let expected = place(None, b"test", 3, &shape).map_err(|e| e.to_string());
        assert_eq!(
            place(Some(&warm), b"test", 3, &shape).map_err(|e| e.to_string()),
            expected
        );
        assert_eq!(warm.recorded(key).is_some(), expected.is_ok());
    }
}

#[test]
fn uncached_layout_matches_wide_integer_arithmetic_at_u64_boundaries() {
    for count in [0, 1, 8, 64] {
        for start in [0, 3, u64::MAX - 1, u64::MAX] {
            for alignment in [0, 1, 2, 3, 5, 16, u64::MAX] {
                for size in [0, 1, 2, u64::MAX] {
                    let shape: Vec<_> = (0..count)
                        .map(|i| (alignment, if i + 1 == count { size } else { 0 }))
                        .collect();
                    let reference = || -> Result<(u64, Vec<u64>), String> {
                        let mut end = u128::from(start);
                        let mut addresses = Vec::new();
                        for &(a, s) in &shape {
                            if a == 0 {
                                return Err("layout alignment must be nonzero".into());
                            }
                            end = end.div_ceil(u128::from(a)) * u128::from(a);
                            addresses.push(
                                u64::try_from(end)
                                    .map_err(|_| "address layout alignment overflow")?,
                            );
                            end += u128::from(s);
                            u64::try_from(end).map_err(|_| "address layout size overflow")?;
                        }
                        Ok((end as u64, addresses))
                    };
                    assert_eq!(
                        place(None, b"test", start, &shape).map_err(|e| e.to_string()),
                        reference()
                    );
                }
            }
        }
    }
}
