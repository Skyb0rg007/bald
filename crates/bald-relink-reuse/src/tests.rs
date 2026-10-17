use super::*;
fn session(path: PathBuf, previous: Entries) -> Session {
    Session {
        path,
        engine: [7; 16],
        warm: !previous.is_empty(),
        previous,
        next: Mutex::default(),
        owned: Mutex::default(),
        retained: AtomicUsize::new(0),
        lookups: AtomicUsize::new(0),
        hits: AtomicUsize::new(0),
        bytes: AtomicUsize::new(0),
        relocated: AtomicUsize::new(0),
        planning: Mutex::default(),
    }
}
fn key(format: &[u8], source: &[u8], target: u64) -> [u8; 16] {
    let mut k = Key::default();
    k.bytes(format);
    k.bytes(source);
    k.word(target);
    k.finish()
}
#[test]
fn source_binding_and_format_changes_miss_and_successful_hits_survive_publication() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("reuse");
    let a = key(b"elf", b"call", 42);
    let original = session(path.clone(), Entries::new());
    original.record_owned(a, b"relocated".to_vec());
    original.save();
    let stored = std::fs::read(&path).unwrap();
    let next = session(path.clone(), decode(&stored, [7; 16]).unwrap());
    assert!(next.probe(key(b"elf", b"call", 43)).is_none());
    assert!(next.probe(key(b"elf", b"jump", 42)).is_none());
    assert!(next.probe(key(b"pe", b"call", 42)).is_none());
    let mut wrong = [0u8; 2];
    assert!(!next.reuse(a, &mut wrong, true));
    let mut output = [0u8; 9];
    assert!(next.reuse(a, &mut output, true));
    assert_eq!(&output, b"relocated");
    assert_eq!(next.relocated.load(Ordering::Relaxed), 1);
    next.save();
    assert!(
        decode(&std::fs::read(path).unwrap(), [7; 16])
            .unwrap()
            .contains_key(&a)
    );
}
#[test]
fn corrupt_truncated_duplicate_and_wrong_engine_stores_are_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let s = session(tmp.path().join("reuse"), Entries::new());
    s.record([1; 16], b"payload");
    s.save();
    let good = std::fs::read(&s.path).unwrap();
    for end in 0..good.len() {
        assert!(decode(&good[..end], [7; 16]).is_none());
    }
    assert!(decode(&good, [8; 16]).is_none());
    for at in 0..good.len() {
        let mut bad = good.clone();
        bad[at] ^= 1;
        assert!(decode(&bad, [7; 16]).is_none());
    }
    let mut duplicate = good.clone();
    duplicate.extend_from_slice(&good[40..]);
    let checksum = hash(&duplicate[24..]);
    duplicate[8..24].copy_from_slice(&checksum);
    assert!(decode(&duplicate, [7; 16]).is_none());
}
#[test]
fn budget_exhaustion_does_not_store_unbounded_results() {
    let tmp = tempfile::tempdir().unwrap();
    let s = session(tmp.path().join("reuse"), Entries::new());
    s.retained.store(LIMIT - 64, Ordering::Relaxed);
    s.record([1; 16], b"x");
    assert!(s.next.lock().unwrap().is_empty());
    s.retained.store(0, Ordering::Relaxed);
    s.record([1; 16], b"x");
    s.record([1; 16], b"x");
    s.record([2; 16], b"");
    assert_eq!(s.next.lock().unwrap().len(), 1);
    assert_eq!(s.retained.load(Ordering::Relaxed), 25);
}
#[test]
fn length_delimited_dependencies_do_not_alias() {
    let mut a = Key::default();
    a.bytes(b"ab");
    a.bytes(b"c");
    let mut b = Key::default();
    b.bytes(b"a");
    b.bytes(b"bc");
    assert_ne!(a.finish(), b.finish());
    let mut a = Key::default();
    a.optional(None);
    let mut b = Key::default();
    b.optional(Some(0));
    assert_ne!(a.finish(), b.finish());
}

#[test]
fn side_writes_replay_together_and_a_bad_range_never_partially_writes() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("reuse");
    let first = session(path.clone(), Entries::new());
    let key = [42; 16];
    let output = b"atom.....thunk";
    let ranges = [0..4, 9..14];
    first.record_ranges(key, output, &ranges);
    first.save();
    let next = session(
        path.clone(),
        decode(&std::fs::read(path).unwrap(), [7; 16]).unwrap(),
    );
    let mut output = [0; 14];
    assert!(!next.reuse_ranges(key, &mut output, &[0..4, 9..15]));
    assert_eq!(output, [0; 14]);
    assert!(next.reuse_ranges(key, &mut output, &ranges));
    assert_eq!(&output[..4], b"atom");
    assert_eq!(&output[4..9], &[0; 5]);
    assert_eq!(&output[9..], b"thunk");
}

#[test]
fn generated_metadata_skips_the_builder_and_never_retains_errors() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("reuse");
    let first = session(path.clone(), Entries::new());
    let bytes = first
        .generate("metadata", [1; 16], || Ok::<_, ()>(b"encoded".to_vec()))
        .unwrap();
    assert_eq!(&*bytes, b"encoded");
    assert!(
        first
            .generate("metadata", [2; 16], || Err::<Vec<u8>, _>("failed"))
            .is_err()
    );
    first.save();
    let second = session(
        path.clone(),
        decode(&std::fs::read(&path).unwrap(), [7; 16]).unwrap(),
    );
    let bytes = second
        .generate::<()>("metadata", [1; 16], || panic!("a hit must skip generation"))
        .unwrap();
    assert_eq!(&*bytes, b"encoded");
    assert!(second.probe([2; 16]).is_none());
}

#[test]
fn enclosing_plan_hit_preserves_nested_plans_for_a_later_geometry_edit() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("reuse");
    let first = session(path.clone(), Entries::new());
    first.record([1; 16], b"parent");
    first.record([2; 16], b"child");
    first.save();
    let second = session(
        path.clone(),
        decode(&std::fs::read(&path).unwrap(), [7; 16]).unwrap(),
    );
    assert!(second.reuse([1; 16], &mut [0; 6], false));
    second.save();
    assert_eq!(second.retained.load(Ordering::Relaxed), 59);
    let entries = decode(&std::fs::read(&path).unwrap(), [7; 16]).unwrap();
    assert_eq!(&*entries[&[2; 16]], b"child");
}
