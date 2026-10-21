use bald_relink_store_index::pages::{Reader, SIZE, encoded_size, find, initial};
use bald_relink_store_index::types::{Entry, Location, Page};
use std::collections::BTreeMap;
use std::sync::Arc;

#[derive(Default)]
struct Memory {
    at: usize,
    pages: BTreeMap<usize, Arc<[u8]>>,
}
impl Memory {
    fn put(&mut self, bytes: &[u8]) -> Option<Location> {
        let location = Location::new(self.at, bytes);
        self.at = location.end()?;
        assert!(
            self.pages
                .insert(location.offset, Arc::from(bytes))
                .is_none()
        );
        Some(location)
    }
    fn find(&self, root: Page, key: [u8; 16]) -> (Option<Option<Location>>, usize) {
        let mut read = 0;
        let result = find(root, key, self.at, |location| {
            let bytes = self.pages.get(&location.offset)?;
            read += bytes.len();
            Some(bytes.clone())
        });
        (result, read)
    }
}
fn rows(count: usize) -> Vec<Entry> {
    (0..count)
        .map(|i| Entry {
            key: (i as u128 * 2).to_be_bytes(),
            value: Location {
                offset: i * 8,
                len: 8,
                digest: (i as u128 + 1).to_le_bytes(),
            },
        })
        .collect()
}
fn fixture(entries: &[Entry]) -> (Memory, Page) {
    let mut memory = Memory {
        at: 16 << 20,
        ..Memory::default()
    };
    let root = initial(entries, |bytes| memory.put(bytes)).unwrap();
    (memory, root)
}

#[test]
fn large_reopened_points_and_absence_read_bounded_metadata() {
    let entries = rows(100_000);
    let (memory, root) = fixture(&entries);
    assert_eq!(encoded_size(entries.len()), Some(memory.at - (16 << 20)));
    assert_eq!(root.count, entries.len());
    assert_eq!(root.logical, 56 * entries.len());
    let mut certificate = Vec::new();
    root.encode(&mut certificate);
    let root = Page::decode(&certificate).unwrap();
    for i in [0, 1364, 1365, 17_019, 99_999] {
        let (found, bytes) = memory.find(root, entries[i].key);
        assert_eq!(found, Some(Some(entries[i].value)));
        assert!(bytes <= 2 * SIZE, "point read {bytes} bytes");
        let (absent, bytes) = memory.find(root, (i as u128 * 2 + 1).to_be_bytes());
        assert_eq!(absent, Some(None));
        assert!(bytes <= 2 * SIZE);
    }
    assert_eq!(memory.find(root, u128::MAX.to_be_bytes()), (Some(None), 0));
}

#[test]
fn missing_or_corrupt_requested_pages_are_errors_not_absence() {
    let entries = rows(3000);
    let (mut memory, root) = fixture(&entries);
    let leaf = *memory.pages.keys().next().unwrap();
    let saved = memory.pages.remove(&leaf).unwrap();
    assert_eq!(memory.find(root, entries[0].key).0, None);
    assert_eq!(
        memory.find(root, entries[2999].key).0,
        Some(Some(entries[2999].value))
    );
    let mut changed = saved.to_vec();
    changed[20] ^= 1;
    memory.pages.insert(leaf, Arc::from(changed));
    assert_eq!(memory.find(root, entries[0].key).0, None);
    memory.pages.insert(leaf, saved);
    assert_eq!(
        memory.find(root, entries[0].key).0,
        Some(Some(entries[0].value))
    );
    let mut false_summary = root;
    false_summary.logical += 1;
    assert_eq!(memory.find(false_summary, entries[0].key).0, None);
    assert_eq!(
        find(
            root,
            entries[0].key,
            root.location.end().unwrap() - 1,
            |_| None
        ),
        None
    );
}

#[test]
fn resealed_malformed_leaf_and_overlapping_directory_fail_closed() {
    let entries = rows(3000);
    let (mut memory, mut root) = fixture(&entries);
    let mut parent = memory.pages[&root.location.offset].to_vec();
    // The second child's first key is now inside the preceding child's range.
    parent[16 + 80..16 + 80 + 16].fill(0);
    root.location = Location::new(root.location.offset, &parent);
    memory.pages.insert(root.location.offset, Arc::from(parent));
    assert_eq!(memory.find(root, entries[2999].key).0, None);

    let entries = rows(17);
    let (mut memory, mut root) = fixture(&entries);
    let mut bytes = memory.pages[&root.location.offset].to_vec();
    // Duplicate two distinct keys while keeping the page's digest valid.
    bytes[16 + 48..16 + 48 + 16].copy_from_slice(&entries[0].key);
    root.location = Location::new(root.location.offset, &bytes);
    memory.pages.insert(root.location.offset, Arc::from(bytes));
    assert_eq!(memory.find(root, entries[0].key).0, None);
}

#[test]
fn builder_rejects_invalid_sources_and_bad_writers() {
    assert!(initial(&[], |_| None).is_none());
    let mut entries = rows(2);
    entries[1].key = entries[0].key;
    assert!(initial(&entries, |_| None).is_none());
    let mut entries = rows(1);
    entries[0].value.offset = usize::MAX;
    assert!(initial(&entries, |_| None).is_none());
    let entries = rows(1);
    assert!(initial(&entries, |bytes| Some(Location::new(0, bytes))).is_none());
    assert!(
        initial(&entries, |bytes| {
            let mut result = Location::new(1 << 20, bytes);
            result.digest[0] ^= 1;
            Some(result)
        })
        .is_none()
    );
}

#[test]
fn repeated_points_authenticate_each_page_once_and_keep_descriptor_checks() {
    let entries = rows(100_000);
    let (memory, root) = fixture(&entries);
    let reader = Reader::default();
    let mut bytes_read = 0;
    for _ in 0..1024 {
        assert_eq!(
            reader.find(root, entries[17_019].key, memory.at, |location| {
                let bytes = memory.pages.get(&location.offset)?.clone();
                bytes_read += bytes.len();
                Some(bytes)
            }),
            Some(Some(entries[17_019].value))
        );
    }
    assert!(bytes_read <= 2 * SIZE, "reread {bytes_read} bytes");
    let mut wrong = root;
    wrong.logical += 1;
    assert_eq!(
        reader.find(wrong, entries[17_019].key, memory.at, |_| panic!(
            "cached page should reject different metadata"
        )),
        None
    );
}

#[test]
fn nested_directory_points_and_compaction_walk_preserve_every_record() {
    // Cross the 1365-entry leaf and 819-child directory capacities.
    let entries = rows(1_118_000);
    let (memory, root) = fixture(&entries);
    let reader = Reader::default();
    let mut read = 0;
    assert_eq!(
        reader.find(root, entries[1_117_999].key, memory.at, |location| {
            let bytes = memory.pages.get(&location.offset)?.clone();
            read += bytes.len();
            Some(bytes)
        }),
        Some(Some(entries[1_117_999].value))
    );
    assert!(read <= 3 * SIZE);
    let mut at = 0;
    reader
        .visit(
            root,
            memory.at,
            |location| memory.pages.get(&location.offset).cloned(),
            |entry| {
                assert_eq!(entry, entries[at]);
                at += 1;
                Some(())
            },
        )
        .unwrap();
    assert_eq!(at, entries.len());
}
