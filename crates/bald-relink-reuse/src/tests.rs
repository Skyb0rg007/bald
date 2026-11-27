use super::*;
fn session(path: PathBuf, previous: Store) -> Session {
    Session {
        path,
        engine: [7; 16],
        warm: !previous.is_empty(),
        previous,
        next: Mutex::default(),
        state_items: Mutex::default(),
        retained: AtomicUsize::new(0),
        lookups: AtomicUsize::new(0),
        hits: AtomicUsize::new(0),
        bytes: AtomicUsize::new(0),
        relocated: AtomicUsize::new(0),
        planning: Mutex::default(),
    }
}
#[test]
fn full_state_components_move_into_one_root_and_drain_once() {
    let s = session(PathBuf::new(), Store::default());
    assert!(s.take_state_items().is_none());
    s.stage_state_items(Vec::new());
    assert_eq!(s.take_state_items(), Some(Vec::new()));
    s.stage_state_items(vec![(3, vec![5])]);
    s.stage_state_items(vec![(7, vec![11])]);
    assert_eq!(s.take_state_items(), Some(vec![(3, vec![5]), (7, vec![11])]));
    assert!(s.take_state_items().is_none());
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
    let original = session(path.clone(), Store::default());
    original.record_owned(a, b"relocated".to_vec());
    original.save();
    let next = session(path.clone(), Store::open(&path, [7; 16]).unwrap());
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
    assert!(Store::open(&path, [7; 16]).unwrap().contains_key(&a));
}
#[test]
fn budget_exhaustion_does_not_store_unbounded_results() {
    let tmp = tempfile::tempdir().unwrap();
    let s = session(tmp.path().join("reuse"), Store::default());
    s.retained.store(LIMIT - 64, Ordering::Relaxed);
    s.record([1; 16], b"x");
    assert!(s.next.lock().unwrap().is_empty());
    s.retained.store(0, Ordering::Relaxed);
    s.record([1; 16], b"x");
    s.record([1; 16], b"x");
    s.record([2; 16], b"");
    assert_eq!(s.next.lock().unwrap().len(), 1);
    assert_eq!(s.retained.load(Ordering::Relaxed), 49);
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
fn chunked_byte_items_keep_order_lengths_and_every_item() {
    let items: Vec<Vec<u8>> = (0..10_000u32).map(|i| vec![i as u8; (i % 300) as usize]).collect();
    let digest = |items: &[Vec<u8>]| {
        let mut key = Key::default();
        key.bytes_chunked(items, Vec::as_slice);
        key.finish()
    };
    let base = digest(&items);
    assert_eq!(base, digest(&items.clone()));
    // A late item, past the first chunk, still changes the key.
    let mut changed = items.clone();
    changed[9_001][0] ^= 1;
    assert_ne!(base, digest(&changed));
    let mut swapped = items.clone();
    swapped.swap(1, 2);
    assert_ne!(base, digest(&swapped));
    assert_ne!(digest(&[b"ab".to_vec(), b"c".to_vec()]), digest(&[b"a".to_vec(), b"bc".to_vec()]));
    assert_ne!(digest(&[]), digest(&[Vec::new()]));
}

#[test]
fn side_writes_replay_together_and_a_bad_range_never_partially_writes() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("reuse");
    let first = session(path.clone(), Store::default());
    let key = [42; 16];
    let output = b"atom.....thunk";
    let ranges = [0..4, 9..14];
    first.record_ranges(key, output, &ranges);
    first.save();
    let next = session(path.clone(), Store::open(&path, [7; 16]).unwrap());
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
    let first = session(path.clone(), Store::default());
    let bytes = first.generate(crate::PlanPhase::ExportMetadata, [1; 16], || Ok::<_, ()>(b"encoded".to_vec())).unwrap();
    assert_eq!(&*bytes, b"encoded");
    assert!(first.generate(crate::PlanPhase::ExportMetadata, [2; 16], || Err::<Vec<u8>, _>("failed")).is_err());
    first.save();
    let second = session(path.clone(), Store::open(&path, [7; 16]).unwrap());
    let bytes = second
        .generate::<()>(crate::PlanPhase::ExportMetadata, [1; 16], || panic!("a hit must skip generation"))
        .unwrap();
    assert_eq!(&*bytes, b"encoded");
    assert!(second.probe([2; 16]).is_none());
}

#[test]
fn enclosing_plan_hit_preserves_nested_plans_for_a_later_geometry_edit() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("reuse");
    let first = session(path.clone(), Store::default());
    first.record([1; 16], b"parent");
    first.record([2; 16], b"child");
    first.save();
    let second = session(path.clone(), Store::open(&path, [7; 16]).unwrap());
    assert!(second.reuse([1; 16], &mut [0; 6], false));
    second.save();
    assert_eq!(second.retained.load(Ordering::Relaxed), 107);
    let entries = Store::open(&path, [7; 16]).unwrap();
    assert_eq!(&*entries.load(&[2; 16]).unwrap(), b"child");
}

#[test]
fn mixed_storage_forms_keep_the_first_payload_and_charge_it_once() {
    let tmp = tempfile::tempdir().unwrap();
    for owned_first in [false, true] {
        let path = tmp.path().join(format!("reuse-{owned_first}"));
        let s = session(path.clone(), Store::default());
        if owned_first {
            s.record_owned([1; 16], b"first".to_vec());
            s.record_shared([1; 16], Arc::from(b"second".as_slice()));
        } else {
            s.record_shared([1; 16], Arc::from(b"first".as_slice()));
            s.record_owned([1; 16], b"second".to_vec());
        }
        assert_eq!(s.next.lock().unwrap().len(), 1);
        assert_eq!(s.retained.load(Ordering::Relaxed), 48 + 5);
        s.save_current();
        let stored = Store::open(&path, [7; 16]).unwrap();
        assert_eq!(&*stored.load(&[1; 16]).unwrap(), b"first");
    }
}

#[test]
fn every_storage_form_obeys_empty_payloads_and_the_exact_budget_boundary() {
    let tmp = tempfile::tempdir().unwrap();
    for form in 0..3 {
        let s = session(tmp.path().join(format!("reuse-{form}")), Store::default());
        let record = |key, bytes: &[u8]| match form {
            0 => s.record(key, bytes),
            1 => s.record_shared(key, Arc::from(bytes)),
            _ => {
                let returned = s.record_owned(key, bytes.to_vec());
                assert_eq!(returned.as_slice(), bytes);
            }
        };
        record([0; 16], b"");
        assert!(s.next.lock().unwrap().is_empty());
        assert_eq!(s.retained.load(Ordering::Relaxed), 0);
        s.retained.store(LIMIT - 56 - 48 - 3, Ordering::Relaxed);
        record([1; 16], b"abc");
        assert_eq!(s.retained.load(Ordering::Relaxed), LIMIT - 56);
        record([2; 16], b"x");
        assert_eq!(s.next.lock().unwrap().len(), 1);
        assert_eq!(s.retained.load(Ordering::Relaxed), LIMIT - 56);
    }
}

#[test]
fn owned_payloads_keep_the_encoders_allocation() {
    let tmp = tempfile::tempdir().unwrap();
    let s = session(tmp.path().join("reuse"), Store::default());
    let original = vec![42; 64];
    let allocation = original.as_ptr();
    let returned = s.record_owned([1; 16], original);
    assert_eq!(returned.as_ptr(), allocation);
    let pending = s.next.lock().unwrap();
    let Payload::Owned(stored) = &pending[&[1; 16]] else {
        panic!("owned results must retain their original allocation");
    };
    assert!(Arc::ptr_eq(&returned, stored));
}

#[test]
fn concurrent_mixed_recording_keeps_one_entry_per_key() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("reuse");
    let s = session(path.clone(), Store::default());
    std::thread::scope(|scope| {
        for worker in 0..8 {
            let s = &s;
            scope.spawn(move || {
                for value in 0..32u8 {
                    if worker % 2 == 0 {
                        s.record_owned([value; 16], vec![value]);
                    } else {
                        s.record_shared([value; 16], Arc::from([value].as_slice()));
                    }
                }
            });
        }
    });
    assert_eq!(s.next.lock().unwrap().len(), 32);
    assert_eq!(s.retained.load(Ordering::Relaxed), 32 * 49);
    s.save_current();
    let stored = Store::open(&path, [7; 16]).unwrap();
    for value in 0..32u8 {
        assert_eq!(&*stored.load(&[value; 16]).unwrap(), &[value]);
    }
}

#[test]
fn cached_words_rebuild_invalid_widths_and_preserve_full_values() {
    let tmp = tempfile::tempdir().unwrap();
    for width in [7, 8, 9] {
        let path = tmp.path().join(format!("word-{width}"));
        let key = [width as u8; 16];
        let first = session(path.clone(), Store::default());
        first.record(key, &vec![0xff; width]);
        first.save();
        let second = session(path.clone(), Store::open(&path, [7; 16]).unwrap());
        let built = std::cell::Cell::new(false);
        assert_eq!(
            second.cached_word(crate::PlanPhase::Layout, key, || {
                built.set(true);
                u64::MAX
            }),
            u64::MAX
        );
        assert_eq!(built.get(), width != 8);
        second.save();
        let third = session(path.clone(), Store::open(&path, [7; 16]).unwrap());
        assert_eq!(third.cached_word(crate::PlanPhase::Layout, key, || panic!("rebuilt a valid word")), u64::MAX);
    }
}

#[test]
fn finished_keys_reset_contents_and_retain_capacity() {
    let mut reused = Key::default();
    for bytes in [b"".as_slice(), b"a\0b", &[b'x'; 4096], b"short"] {
        let mut expected = Key::default();
        for key in [&mut reused, &mut expected] {
            key.compact_bytes(bytes);
            key.word(17);
            key.bytes(b"nested");
        }
        let capacity = reused.0.capacity();
        assert_eq!(reused.finish_reset(), expected.finish());
        assert!(reused.0.is_empty());
        assert_eq!(reused.0.capacity(), capacity);
    }
    assert_eq!(reused.finish_reset(), Key::default().finish());
}

#[test]
fn paired_byte_fields_preserve_the_existing_key_encoding_for_every_view() {
    for len in [0, 1, 15, 16, 17, 4096, 1 << 20] {
        let bytes = vec![0x5a; len];
        let equal = bytes.clone();
        let changed = vec![0xa5; len];
        for second in [&bytes[..], &equal[..], &changed[..], &bytes[..len / 2]] {
            let mut previous = Key::default();
            let mut paired = Key::default();
            for key in [&mut previous, &mut paired] {
                key.bytes(b"prefix");
                key.word(42);
            }
            previous.bytes(&bytes);
            previous.bytes(second);
            paired.byte_pair(&bytes, second);
            for key in [&mut previous, &mut paired] {
                key.bytes(b"suffix");
            }
            assert_eq!(paired.0, previous.0);
            assert_eq!(paired.finish(), previous.finish());
        }
    }
}
#[test]
fn large_retention_preflight_keeps_exact_fits_and_retries_after_publication() {
    let tmp = tempfile::tempdir().unwrap();
    for len in [4 << 20, (4 << 20) + 1] {
        let path = tmp.path().join(format!("reuse-{len}"));
        let s = session(path.clone(), Store::default());
        let bytes = vec![0x5a; len];
        let first = [1; 16];
        let retry = [2; 16];
        // Model budget charged to prior history: this payload exactly fills
        // the remaining capacity, then current-only publication releases it.
        s.retained.store(LIMIT - 56 - 48 - len, Ordering::Relaxed);
        s.record(first, &bytes);
        assert_eq!(s.retained.load(Ordering::Relaxed), LIMIT - 56);
        s.record(retry, &bytes);
        assert!(!s.next.lock().unwrap().contains_key(&retry));
        s.save_current();
        s.record(retry, &bytes);
        assert!(s.next.lock().unwrap().contains_key(&retry));
        s.save_current();
        let stored = Store::open(&path, [7; 16]).unwrap();
        assert_eq!(&*stored.load(&first).unwrap(), bytes);
        assert_eq!(&*stored.load(&retry).unwrap(), bytes);
    }
}

#[test]
fn concurrent_large_recordings_keep_the_final_budget_check() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("reuse");
    let s = session(path.clone(), Store::default());
    let bytes: Arc<[u8]> = Arc::from(vec![0xa5; 6 << 20]);
    s.retained.store(LIMIT - 56 - 2 * (48 + bytes.len()), Ordering::Relaxed);
    std::thread::scope(|scope| {
        for worker in 0..8u8 {
            let s = &s;
            let bytes = &bytes;
            scope.spawn(move || s.record([worker; 16], bytes));
        }
    });
    let keys: Vec<_> = s.next.lock().unwrap().keys().copied().collect();
    assert_eq!(keys.len(), 2);
    assert_eq!(s.retained.load(Ordering::Relaxed), LIMIT - 56);
    s.save_current();
    let stored = Store::open(&path, [7; 16]).unwrap();
    for key in keys {
        assert_eq!(&*stored.load(&key).unwrap(), bytes.as_ref());
    }
}

#[test]
fn plan_phases_are_declared_in_name_order() {
    use crate::PlanPhase as P;
    let phases = [
        P::AddressRegions,
        P::AddressRuns,
        P::ArchiveClosure,
        P::ArchiveOrder,
        P::Compression,
        P::DebugCuRanges,
        P::DebugCuSymbols,
        P::DebugIndex,
        P::Definitions,
        P::ExportMetadata,
        P::Gc,
        P::Icf,
        P::IcfCandidates,
        P::Layout,
        P::MachoIcfComponents,
        P::PeGcNodes,
        P::PeIcfComponents,
        P::ScriptExpressions,
    ];
    for pair in phases.windows(2) {
        assert!(pair[0] < pair[1] && pair[0].name() < pair[1].name(), "{} {}", pair[0], pair[1]);
    }
}
