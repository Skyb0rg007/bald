use super::*;
#[cfg(target_os = "linux")]
use std::cell::Cell;

/// A file old enough that its generation is trusted.
#[cfg(target_os = "linux")]
fn settled(directory: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let path = directory.join(name);
    std::fs::write(&path, bytes).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(60));
    path
}

#[cfg(target_os = "linux")]
fn time(path: &Path) -> bald_input_name::NoteTime {
    bald_input_name::note_time(&std::fs::metadata(path).unwrap())
}

#[cfg(target_os = "linux")]
#[test]
fn a_later_link_takes_the_digest_and_a_rewrite_is_hashed_again() {
    let directory = tempfile::tempdir().unwrap();
    let input = settled(directory.path(), "a.o", b"object bytes");
    let computed = Cell::new(0);
    let hash = |value: u64| {
        computed.set(computed.get() + 1);
        value
    };
    let first = Store::open(directory.path()).unwrap();
    assert_eq!(first.digest(&input, 12, time(&input), || hash(7)), Some(7));
    first.publish();
    let second = Store::open(directory.path()).unwrap();
    assert_eq!(second.digest(&input, 12, time(&input), || hash(9)), Some(7));
    assert_eq!(computed.get(), 1, "the stored digest is reused");
    // The same size and mtime restored, as `cp -p` leaves them: the change
    // time still moves, and with it the generation.
    let modified = std::fs::metadata(&input).unwrap().modified().unwrap();
    std::fs::write(&input, b"OBJECT BYTES").unwrap();
    std::fs::File::options().write(true).open(&input).unwrap().set_modified(modified).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(60));
    let third = Store::open(directory.path()).unwrap();
    assert_eq!(third.digest(&input, 12, time(&input), || hash(11)), Some(11));
    assert_eq!(computed.get(), 2);
}

#[cfg(target_os = "linux")]
#[test]
fn a_file_changed_since_its_note_or_just_now_is_left_to_the_caller() {
    let directory = tempfile::tempdir().unwrap();
    let input = settled(directory.path(), "a.o", b"bytes");
    let store = Store::open(directory.path()).unwrap();
    assert_eq!(store.digest(&input, 6, time(&input), || 1), None, "another size");
    let fresh = directory.path().join("fresh.o");
    std::fs::write(&fresh, b"bytes").unwrap();
    assert_eq!(store.digest(&fresh, 5, time(&fresh), || 1), None, "changed within a tick");
    assert!(store.added.lock().unwrap().is_empty());
}

#[test]
fn torn_records_are_skipped_and_conflicting_ones_trust_neither() {
    let generation = |n: u64| Generation::from_words([n; 7]);
    let mut bytes = MAGIC.to_vec();
    bytes.extend_from_slice(&encode(generation(1), 10));
    bytes.extend_from_slice(&encode(generation(2), 20));
    bytes.extend_from_slice(&encode(generation(2), 21));
    let mut torn = encode(generation(3), 30);
    torn[5] ^= 1;
    bytes.extend_from_slice(&torn);
    bytes.extend_from_slice(&encode(generation(4), 40)[..RECORD - 1]);
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(directory.path().join("digests"), &bytes).unwrap();
    let store = Store::open(directory.path()).unwrap();
    assert_eq!(store.known.get(&generation(1)), Some(&10));
    assert_eq!(store.known.get(&generation(2)), Some(&0));
    assert!(!store.known.contains_key(&generation(3)) && !store.known.contains_key(&generation(4)));
}

#[cfg(unix)]
#[test]
fn a_long_store_keeps_its_latest_records() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("digests");
    let count = (COMPACT_AT as usize / RECORD) + 10;
    let mut bytes = MAGIC.to_vec();
    for n in 0..count as u64 {
        bytes.extend_from_slice(&encode(Generation::from_words([n; 7]), n + 1));
    }
    std::fs::write(&path, &bytes).unwrap();
    let store = Store::open(directory.path()).unwrap();
    assert_eq!(store.known.len(), count, "this link still reads them all");
    let kept = records(&std::fs::read(&path).unwrap());
    assert_eq!(kept.len(), KEEP);
    assert_eq!(kept.last().unwrap().1, count as u64);
    assert_eq!(kept[0].1, (count - KEEP) as u64 + 1);
}

#[cfg(unix)]
#[test]
fn concurrent_appends_keep_whole_records() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("digests");
    std::thread::scope(|scope| {
        for thread in 0..8u64 {
            let path = &path;
            scope.spawn(move || {
                for n in 0..50u64 {
                    let records: Vec<u8> = (0..20u64)
                        .flat_map(|k| encode(Generation::from_words([thread * 10_000 + n * 100 + k; 7]), 1))
                        .collect();
                    append(path, &records).unwrap();
                }
            });
        }
    });
    let bytes = std::fs::read(&path).unwrap();
    assert_eq!(records(&bytes).len(), 8 * 50 * 20);
    assert_eq!((bytes.len() - MAGIC.len()) % RECORD, 0);
}
