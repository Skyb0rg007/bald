//! Validated whole-graph fold maps, retained in a canonical on-disk order.

use bald_relink_reuse::Session;
use rustc_hash::FxHashMap;
use std::hash::Hash;

#[inline]
fn decode(bytes: &[u8]) -> Option<Vec<[usize; 4]>> {
    if bytes.first() == Some(&b'B') {
        bald_cache_codec::indices::decode(bytes)
    } else {
        serde_json::from_slice(bytes).ok()
    }
}

pub fn reuse<I: Copy + Eq + Hash>(
    session: Option<&Session>,
    key: [u8; 16],
    valid: impl Fn(usize, usize) -> bool,
    make_id: impl Fn(usize, usize) -> I,
    indices: impl Fn(I) -> [usize; 2],
    build: impl FnOnce() -> FxHashMap<I, I>,
) -> FxHashMap<I, I> {
    if let Some(session) = session
        && let Some(bytes) = session.probe_plan("icf", key)
        && let Some(rows) = decode(&bytes)
        && rows.iter().all(|&[a, b, c, d]| valid(a, b) && valid(c, d))
    {
        let result = rows
            .into_iter()
            .map(|[a, b, c, d]| (make_id(a, b), make_id(c, d)))
            .collect();
        session.accept_plan("icf", key, bytes);
        return result;
    }
    let result = build();
    if let Some(session) = session {
        let mut rows: Vec<_> = result
            .iter()
            .map(|(&a, &b)| {
                let first = indices(a);
                let [c, d] = indices(b);
                let [a, b] = first;
                [a, b, c, d]
            })
            .collect();
        rows.sort_unstable();
        // Preserve the tiny JSON representation and avoid a serializer
        // allocation for an empty map. Larger maps use bounded varints.
        if rows.is_empty() {
            session.record(key, b"[]");
        } else if rows.len() < 4 {
            if let Ok(bytes) = serde_json::to_vec(&rows) {
                session.record(key, &bytes);
            }
        } else if let Some(bytes) = bald_cache_codec::indices::encode(&rows) {
            session.record(key, &bytes);
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::reuse;
    use bald_input_cache_state::{CacheHandles, open_for_output};
    use bald_input_storage::LinkStorage;
    use bald_relink_reuse::Session;
    use rustc_hash::FxHashMap;

    #[test]
    fn malformed_fold_maps_rebuild_and_valid_maps_reuse_canonical_records() {
        let tmp = tempfile::tempdir().unwrap();
        let storage = LinkStorage::new();
        let mode = bald_env::CacheMode::Path(tmp.path().join("cache"));
        let cache =
            open_for_output(&storage, &mode, &tmp.path().join("out"), 1, 1, 1, true).unwrap();
        let read = CacheHandles::new(Some(&cache)).commit().read();
        let expected: FxHashMap<_, _> = [((0, 0), (0, 1)), ((0, 3), (0, 2))].into_iter().collect();
        let encoded = b"[[0,0,0,1],[0,3,0,2]]";
        let records: [&[u8]; 5] = [
            encoded,
            b"not json",
            b"[[1,0,0,1]]",
            b"[[0,4,0,1]]",
            b"[[0,0,0,4]]",
        ];
        let session = Session::open_proven(read, "test-folds").unwrap();
        for (index, bytes) in records.iter().enumerate() {
            session.record([index as u8; 16], bytes);
        }
        session.save();
        let session = Session::open_proven(read, "test-folds").unwrap();
        for index in 0..records.len() {
            let mut rebuilt = false;
            let result = reuse(
                Some(&session),
                [index as u8; 16],
                |object, section| object == 0 && section < 4,
                |object, section| (object, section),
                |(object, section)| [object, section],
                || {
                    rebuilt = true;
                    expected.clone()
                },
            );
            assert_eq!(result, expected);
            assert_eq!(rebuilt, index != 0);
        }
        session.save();
        let session = Session::open_proven(read, "test-folds").unwrap();
        for index in 0..records.len() {
            assert_eq!(&*session.probe([index as u8; 16]).unwrap(), encoded);
        }
    }
}
