use super::{MAX_BYTES, Snapshots, path, store};
use bald_input_cache_notes::{CacheNoteRecord, cache_notes_encoded_len, encode_cache_notes};
use bald_input_fingerprint::probe_hash;
use bald_input_name::note_time;
use bald_input_note::Note;

fn object(value: u8) -> Vec<u8> {
    let mut data = vec![value; 4096];
    data[..6].copy_from_slice(b"\x7fELF\x02\x01");
    data[16..20].copy_from_slice(&[1, 0, 62, 0]);
    data
}
fn encoded(notes: &[Note<'_>], hashes: &[u64]) -> Vec<u8> {
    let mut data = vec![
        0;
        cache_notes_encoded_len(
            notes.iter().map(|n| n.path.as_str()),
            std::iter::empty::<&str>(),
            std::iter::empty::<&str>()
        )
        .unwrap()
    ];
    encode_cache_notes(
        notes.iter().zip(hashes).map(|(n, &content_hash)| CacheNoteRecord {
            path: &n.path,
            size: n.size,
            time: n.time,
            content_hash,
        }),
        std::iter::empty::<&str>(),
        std::iter::empty::<&str>(),
        &mut data,
    )
    .unwrap();
    data
}
#[test]
fn owned_values_require_current_identity_and_digest_and_append_only_changes() {
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("cache");
    let original = object(7);
    let changed = object(9);
    let third = object(11);
    let inputs: Vec<_> = (0..64).map(|i| dir.path().join(format!("input{i}.o"))).collect();
    for p in &inputs {
        std::fs::write(p, &original).unwrap();
    }
    std::thread::sleep(std::time::Duration::from_millis(50));
    let mut notes: Vec<_> = inputs
        .iter()
        .enumerate()
        .map(|(i, p)| Note {
            path: p.to_str().unwrap().into(),
            size: original.len() as u64,
            time: note_time(&std::fs::metadata(p).unwrap()),
            racy: false,
            stable: i % 2 == 0,
            data: &original,
            content_hash: Default::default(),
        })
        .collect();
    let mut hashes = vec![probe_hash(&original); 64];
    store::publish(&cache, None, &notes, &hashes).unwrap();
    let before = std::fs::metadata(path(&cache)).unwrap().len();
    let manifest = encoded(&notes, &hashes);
    let pool = Snapshots::open(&cache, &manifest, 0).unwrap();
    let read = pool.read(&notes[0].path, &inputs[0]).unwrap();
    assert_eq!(read.data, original);
    assert_eq!(read.data.as_ptr() as usize % 8, 0);
    assert_eq!(pool.hits(), 1);
    let modified = read.metadata.modified().unwrap();
    std::fs::write(&inputs[0], &changed).unwrap();
    std::fs::File::options().write(true).open(&inputs[0]).unwrap().set_modified(modified).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(50));
    assert!(pool.read(&notes[0].path, &inputs[0]).is_none());
    assert_eq!(read.data, original, "source writes cannot mutate the private generation");
    notes[0].data = &changed;
    notes[0].time = note_time(&std::fs::metadata(&inputs[0]).unwrap());
    hashes[0] = probe_hash(&changed);
    store::publish(&cache, Some(&pool), &notes, &hashes).unwrap();
    assert!(std::fs::metadata(path(&cache)).unwrap().len() < before + 8192);
    let manifest = encoded(&notes, &hashes);
    let next = Snapshots::open(&cache, &manifest, 0).unwrap();
    assert_eq!(next.bytes(notes[0].size, hashes[0]).unwrap(), changed);
    assert!(next.bytes(notes[0].size, 1).is_none());
    // Corrupt a retained value, then prove that a newer copy repairs it.
    let mut bytes = std::fs::read(path(&cache)).unwrap();
    let at = next.entries[&hashes[1]].bytes.start + 100;
    bytes[at] ^= 1;
    std::fs::write(path(&cache), &bytes).unwrap();
    let broken = Snapshots::open(&cache, &manifest, 0).unwrap();
    assert!(broken.read(&notes[1].path, &inputs[1]).is_none());
    store::publish(&cache, Some(&broken), &notes, &hashes).unwrap();
    let fixed = Snapshots::open(&cache, &manifest, 0).unwrap();
    assert!(fixed.read(&notes[1].path, &inputs[1]).is_some());
    // A torn trailer is never appended behind; publication compacts it away.
    let mut bytes = std::fs::read(path(&cache)).unwrap();
    bytes.extend_from_slice(&[1, 2, 3]);
    std::fs::write(path(&cache), &bytes).unwrap();
    let torn = Snapshots::open(&cache, &manifest, 0).unwrap();
    assert!(!torn.complete);
    std::fs::write(&inputs[0], &third).unwrap();
    notes[0].data = &third;
    hashes[0] = probe_hash(&third);
    notes[0].time = note_time(&std::fs::metadata(&inputs[0]).unwrap());
    store::publish(&cache, Some(&torn), &notes, &hashes).unwrap();
    let manifest = encoded(&notes, &hashes);
    assert!(std::fs::metadata(path(&cache)).unwrap().len() <= MAX_BYTES as u64);
    assert!(Snapshots::open(&cache, &manifest, 0).unwrap().complete);
    std::fs::File::options().write(true).open(path(&cache)).unwrap().set_len(MAX_BYTES as u64 + 8).unwrap();
    assert!(Snapshots::open(&cache, &manifest, 0).is_none());
    store::publish(&cache, Some(&torn), &notes, &hashes).unwrap();
    assert!(std::fs::metadata(path(&cache)).unwrap().len() <= MAX_BYTES as u64);
    let mut racy = notes.clone();
    racy[1].time.stamp = 0;
    let manifest = encoded(&racy, &hashes);
    let pool = Snapshots::open(&cache, &manifest, 0).unwrap();
    assert!(pool.read(&racy[1].path, &inputs[1]).is_none());
}
#[test]
fn malformed_and_truncated_pool_frames_never_create_unchecked_values() {
    let dir = tempfile::tempdir().unwrap();
    let pool = dir.path().join("pool");
    let raw = object(4);
    let note = Note {
        path: "a.o".into(),
        size: 4096,
        time: bald_input_name::NoteTime { mtime_ns: 1, stamp: 1 },
        racy: false,
        stable: true,
        data: &raw,
        content_hash: Default::default(),
    };
    let mut data = super::MAGIC.to_vec();
    super::store::append(&mut data, &note, probe_hash(&raw));
    for end in 0..data.len() {
        std::fs::write(&pool, &data[..end]).unwrap();
        if let Some((words, entries, _, _)) = super::pool::load(&pool) {
            for e in entries.values() {
                assert!(e.bytes.end <= words.len() * 8);
            }
        }
    }
    for at in [8, 12, 16] {
        let mut bad = data.clone();
        bad[at..at + 4].fill(255);
        std::fs::write(&pool, bad).unwrap();
        let (_, entries, _, _) = super::pool::load(&pool).unwrap();
        if at != 16 {
            assert!(entries.is_empty());
        }
    }
}

#[test]
fn streamed_records_are_laid_out_as_appended_ones() {
    let dir = tempfile::tempdir().unwrap();
    let raws = [object(4), object(5)];
    let notes: Vec<Note<'_>> = raws
        .iter()
        .enumerate()
        .map(|(i, raw)| Note {
            path: format!("{i}.o"),
            size: raw.len() as u64 - i as u64,
            time: bald_input_name::NoteTime { mtime_ns: 1, stamp: 1 },
            racy: false,
            stable: true,
            // An odd length shows the padding.
            data: &raw[..raw.len() - i],
            content_hash: Default::default(),
        })
        .collect();
    let mut expected = super::MAGIC.to_vec();
    let records: Vec<_> = notes.iter().map(|note| (note, probe_hash(note.data))).collect();
    for &(note, hash) in &records {
        super::store::append(&mut expected, note, hash);
    }
    let path = dir.path().join("streamed");
    let mut file = std::fs::File::create(&path).unwrap();
    super::store::write_records(&mut file, super::MAGIC, &records).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), expected);
}
