use bald_elf_incr_cet_state::{OVERRIDES_KEY, Overrides, Record, Target, empty_overrides, key};
use bald_env::CacheMode;
use bald_input_cache_state::{CacheHandles, open_for_output};
use bald_input_storage::LinkStorage;
use bald_relink_reuse::Session;
use bald_relink_state_map::{Tree, initial};
use std::{path::Path, sync::Arc};
fn session(dir: &Path) -> Arc<Session> {
    let storage = LinkStorage::new();
    let state = open_for_output(
        &storage,
        &CacheMode::Path(dir.join("cache")),
        &dir.join("out"),
        1,
        1,
        0,
        true,
    )
    .unwrap();
    Session::open_proven(
        CacheHandles::new(Some(&state)).commit().read(),
        "cet-state-test",
    )
    .unwrap()
}
#[test]
fn owner_overrides_survive_reopening_and_reverts_preserve_cold_snapshots() {
    let dir = tempfile::tempdir().unwrap();
    let s = session(dir.path());
    let baseline = Target {
        count: 0,
        hard: false,
        raw: true,
    };
    let row = Record {
        current: baseline,
        baseline,
        owners: vec![7, 9],
    };
    let root = initial(
        &s,
        vec![
            (key(100), row.encode().unwrap()),
            (OVERRIDES_KEY, empty_overrides()),
        ],
    )
    .unwrap();
    s.save();
    let s = session(dir.path());
    let mut main = Tree::new(&s, root).unwrap();
    let mut changes = Overrides::open(&s, &main).unwrap();
    assert!(changes.range(7, 0, 200).unwrap().is_empty());
    let referenced = Target {
        count: 3,
        ..baseline
    };
    changes.set(&mut main, 100, referenced).unwrap();
    for owner in [7, 9] {
        assert_eq!(
            changes.range(owner, 100, 101).unwrap().get(&100),
            Some(&referenced)
        );
    }
    assert!(changes.range(8, 0, 200).unwrap().is_empty());
    assert!(changes.range(7, 0, 100).unwrap().is_empty());
    changes.finish(&mut main).unwrap();
    let current = main.root();
    s.save();
    let reopened = session(dir.path());
    let mut main = Tree::new(&reopened, current).unwrap();
    let mut changes = Overrides::open(&reopened, &main).unwrap();
    assert_eq!(
        changes.range(9, 0, 200).unwrap().get(&100),
        Some(&referenced)
    );
    changes.set(&mut main, 100, baseline).unwrap();
    assert!(changes.range(7, 0, 200).unwrap().is_empty());
    assert!(changes.range(9, 0, 200).unwrap().is_empty());
    changes.finish(&mut main).unwrap();
    assert_eq!(
        Record::decode(&main.get(key(100)).unwrap().unwrap()),
        Some(row)
    );
    assert!(
        Overrides::open(&reopened, &Tree::new(&reopened, root).unwrap())
            .unwrap()
            .range(7, 0, 200)
            .unwrap()
            .is_empty()
    );
}
#[test]
fn malformed_records_never_create_authoritative_absence() {
    let row = Record {
        current: Target {
            count: 3,
            raw: true,
            hard: false,
        },
        baseline: Target {
            count: 0,
            raw: false,
            hard: true,
        },
        owners: vec![1, 7],
    };
    let bytes = row.encode().unwrap();
    assert_eq!(Record::decode(&bytes), Some(row.clone()));
    for n in 0..bytes.len() {
        assert!(Record::decode(&bytes[..n]).is_none());
    }
    let mut bad = row;
    bad.owners = vec![7, 1];
    assert!(bad.encode().is_none());
    let mut bytes = bytes;
    bytes.push(0);
    assert!(Record::decode(&bytes).is_none());
}
