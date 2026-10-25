use super::*;
fn initial(path: &Path, values: &[(Key, &[u8])]) -> Store {
    Store::default()
        .publish(path, [7; 16], values.iter().copied().collect(), true)
        .unwrap();
    Store::open(path, [7; 16]).unwrap()
}
#[test]
fn open_is_lazy_and_unchanged_payloads_are_not_rewritten() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("store");
    let first = initial(&path, &[([1; 16], b"old"), ([2; 16], b"untouched")]);
    assert!(first.records.iter().all(|r| r.loaded.get().is_none()));
    let old = first.load(&[1; 16]).unwrap();
    let before = std::fs::read(&path).unwrap();
    first
        .publish(
            &path,
            [7; 16],
            BTreeMap::from([([1; 16], old.as_ref()), ([3; 16], b"new".as_slice())]),
            true,
        )
        .unwrap();
    let after = std::fs::read(&path).unwrap();
    assert_eq!(&after[..before.len()], before);
    assert!(first.record(&[2; 16]).unwrap().loaded.get().is_none());
    let next = Store::open(&path, [7; 16]).unwrap();
    assert_eq!(
        first.record(&[1; 16]).unwrap().location.offset,
        next.record(&[1; 16]).unwrap().location.offset
    );
    for (key, value) in [
        ([1; 16], b"old".as_slice()),
        ([2; 16], b"untouched"),
        ([3; 16], b"new"),
    ] {
        assert_eq!(&*next.load(&key).unwrap(), value);
    }
}
#[test]
fn corrupt_payload_is_rejected_only_when_requested() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("store");
    let first = initial(&path, &[([1; 16], b"good"), ([2; 16], b"bad")]);
    let mut file = OpenOptions::new().write(true).open(&path).unwrap();
    file.seek(SeekFrom::Start(
        first.record(&[2; 16]).unwrap().location.offset as u64,
    ))
    .unwrap();
    file.write_all(b"BAD").unwrap();
    let next = Store::open(&path, [7; 16]).unwrap();
    assert_eq!(&*next.load(&[1; 16]).unwrap(), b"good");
    assert!(next.load(&[2; 16]).is_none());
}
#[test]
fn malformed_metadata_wrong_engine_and_duplicate_keys_decline() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("store");
    initial(&path, &[([1; 16], b"value")]);
    let good = std::fs::read(&path).unwrap();
    assert!(Store::open(&path, [8; 16]).is_none());
    for end in 0..good.len() {
        std::fs::write(&path, &good[..end]).unwrap();
        assert!(Store::open(&path, [7; 16]).is_none());
    }
    for at in 5..good.len() {
        let mut bad = good.clone();
        bad[at] ^= 1;
        std::fs::write(&path, bad).unwrap();
        assert!(Store::open(&path, [7; 16]).is_none());
    }
    let index = &good[5..good.len() - FOOTER];
    let mut duplicate = index.to_vec();
    duplicate.extend_from_slice(&index[16..]);
    let mut bytes = good[..5].to_vec();
    bytes.extend_from_slice(&duplicate);
    bytes.extend_from_slice(b"BRUSE004");
    bytes.extend_from_slice(&(duplicate.len() as u64).to_le_bytes());
    bytes.extend_from_slice(&hash(&duplicate));
    std::fs::write(&path, bytes).unwrap();
    assert!(Store::open(&path, [7; 16]).is_none());
}
#[test]
fn compaction_bounds_garbage_and_old_readers_remain_valid() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("store");
    let old = initial(&path, &[([1; 16], b"old reader")]);
    for i in 2..50 {
        let current = Store::open(&path, [7; 16]).unwrap();
        current
            .publish(
                &path,
                [7; 16],
                BTreeMap::from([([i; 16], b"next".as_slice())]),
                false,
            )
            .unwrap();
        let next = Store::open(&path, [7; 16]).unwrap();
        assert!(!next.contains_key(&[1; 16]));
        assert_eq!(&*next.load(&[i; 16]).unwrap(), b"next");
        assert!(std::fs::metadata(&path).unwrap().len() <= (2 * (16 + FOOTER + ENTRY + 4)) as u64);
    }
    assert_eq!(&*old.load(&[1; 16]).unwrap(), b"old reader");
}
#[test]
fn stale_publishers_refresh_log_coordinates_and_locked_writes_skip() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("store");
    let stale = initial(&path, &[([1; 16], b"old reader")]);
    Store::default()
        .publish(
            &path,
            [7; 16],
            BTreeMap::from([([2; 16], b"new generation".as_slice())]),
            false,
        )
        .unwrap();
    stale
        .publish(&path, [7; 16], BTreeMap::new(), true)
        .unwrap();
    assert_eq!(
        &*Store::open(&path, [7; 16]).unwrap().load(&[1; 16]).unwrap(),
        b"old reader"
    );
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    lock.lock().unwrap();
    assert!(
        stale
            .publish(&path, [7; 16], BTreeMap::new(), true)
            .is_none()
    );
}
#[test]
fn readers_recover_the_last_complete_publication_after_an_interrupted_append() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("store");
    let old = initial(&path, &[([1; 16], b"old")]);
    let good = std::fs::read(&path).unwrap();
    let mut file = OpenOptions::new().append(true).open(&path).unwrap();
    // Include false footer markers, cross the reverse-scan block boundary,
    // and stop partway through the final footer.
    file.write_all(&vec![0xaa; 70 << 10]).unwrap();
    file.write_all(b"BRUSE004\0\0\0").unwrap();
    drop(file);
    assert_eq!(
        &*Store::open(&path, [7; 16]).unwrap().load(&[1; 16]).unwrap(),
        b"old"
    );
    old.publish(
        &path,
        [7; 16],
        BTreeMap::from([([2; 16], b"new".as_slice())]),
        true,
    )
    .unwrap();
    let next = Store::open(&path, [7; 16]).unwrap();
    assert_eq!(&*next.load(&[2; 16]).unwrap(), b"new");
    assert_eq!(&*next.load(&[1; 16]).unwrap(), b"old");
    assert!(std::fs::metadata(&path).unwrap().len() < good.len() as u64 + 200);
}

#[test]
fn sealed_but_invalid_lengths_offsets_and_budgets_are_rejected_without_panics() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("store");
    initial(&path, &[([1; 16], b"value")]);
    let good = std::fs::read(&path).unwrap();
    let original = &good[5..good.len() - FOOTER];
    for (field, value) in [
        (32, u64::MAX),
        (40, u64::MAX),
        (40, 0),
        (40, LIMIT as u64),
        (40, 6),
    ] {
        let mut index = original.to_vec();
        index[field..field + 8].copy_from_slice(&value.to_le_bytes());
        let mut bytes = good[..5].to_vec();
        bytes.extend_from_slice(&index);
        bytes.extend_from_slice(b"BRUSE004");
        bytes.extend_from_slice(&(index.len() as u64).to_le_bytes());
        bytes.extend_from_slice(&hash(&index));
        std::fs::write(&path, bytes).unwrap();
        assert!(Store::open(&path, [7; 16]).is_none());
    }
}

#[test]
fn compaction_borrows_authenticated_history_and_omits_corrupt_records() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("store");
    let first = initial(
        &path,
        &[
            ([1; 16], b"mapped"),
            ([2; 16], b"loaded"),
            ([3; 16], b"unread corruption"),
            ([4; 16], b"read corruption"),
        ],
    );
    let loaded = first.load(&[2; 16]).unwrap();
    let mut file = OpenOptions::new().write(true).open(&path).unwrap();
    for key in [[2; 16], [3; 16], [4; 16]] {
        file.seek(SeekFrom::Start(
            first.record(&key).unwrap().location.offset as u64,
        ))
        .unwrap();
        file.write_all(b"!").unwrap();
    }
    assert!(first.load(&[4; 16]).is_none());
    // Force replacement, including when the history still fits the budget.
    file.seek(SeekFrom::End(0)).unwrap();
    file.write_all(&[0; 4096]).unwrap();
    first
        .publish(
            &path,
            [7; 16],
            BTreeMap::from([([5; 16], b"fresh".as_slice())]),
            true,
        )
        .unwrap();
    // Compaction must not allocate an owned copy of previously unread history.
    assert!(first.record(&[1; 16]).unwrap().loaded.get().is_none());
    assert!(first.record(&[3; 16]).unwrap().loaded.get().is_none());
    let next = Store::open(&path, [7; 16]).unwrap();
    for (key, value) in [
        ([1; 16], b"mapped".as_slice()),
        ([2; 16], &loaded),
        ([5; 16], b"fresh"),
    ] {
        assert_eq!(&*next.load(&key).unwrap(), value);
    }
    assert!(!next.contains_key(&[3; 16]));
    assert!(!next.contains_key(&[4; 16]));
    let expected = tmp.path().join("expected");
    initial(
        &expected,
        &[
            ([1; 16], b"mapped"),
            ([2; 16], b"loaded"),
            ([5; 16], b"fresh"),
        ],
    );
    assert_eq!(
        std::fs::read(&path).unwrap(),
        std::fs::read(expected).unwrap()
    );
    assert_eq!(&*first.load(&[1; 16]).unwrap(), b"mapped");
}

#[test]
fn compaction_seals_new_values_even_when_an_old_key_and_length_match() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("store");
    let first = initial(&path, &[([1; 16], b"old")]);
    OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap()
        .write_all(&[0; 4096])
        .unwrap();
    first
        .publish(
            &path,
            [7; 16],
            BTreeMap::from([([1; 16], b"new".as_slice())]),
            true,
        )
        .unwrap();
    let next = Store::open(&path, [7; 16]).unwrap();
    assert_eq!(&*next.load(&[1; 16]).unwrap(), b"new");
    assert_eq!(&*first.load(&[1; 16]).unwrap(), b"old");
}
