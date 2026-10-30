//! Bounded immutable raw inputs, proposed by a pool and proved by current notes.
use bald_input_cache_notes::{CacheNoteView, DecodedCacheNotes};
use bald_input_fingerprint::probe_hash;
use bald_input_name::{changed_recently, note_time};
use rustc_hash::FxHashMap;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};
pub mod mapping;
mod pool;
pub mod store;

const MAGIC: &[u8; 8] = b"BISNAP\0\x02";
const MAX_BYTES: usize = 8 << 20;
const MAX_ITEM: usize = 32 << 10;
const MAX_RECORDS: usize = 8192;
const MIN_FILES: usize = 64;
const MIN_BYTES: usize = 256 << 10;

struct Entry {
    bytes: std::ops::Range<usize>,
    digest: u64,
    hash: OnceLock<u64>,
}
pub struct Snapshots<'a> {
    words: Vec<u64>,
    entries: FxHashMap<u64, Entry>,
    notes: FxHashMap<&'a str, CacheNoteView<'a>>,
    #[cfg(target_os = "linux")]
    records: usize,
    #[cfg(target_os = "linux")]
    complete: bool,
    hits: AtomicUsize,
}
pub struct Read<'a> {
    pub hash: u64,
    pub stable: bool,
    pub data: &'a [u8],
    pub metadata: std::fs::Metadata,
}
impl<'source> Read<'source> {
    /// Only private bytes can carry immutable-generation provenance.
    pub fn source(&self) -> bald_input_note::Bytes<'source> {
        if !self.stable {
            bald_input_note::Bytes::Unproven(self.data)
        } else if self.hash == 0 {
            bald_input_note::Bytes::Stable(self.data)
        } else {
            bald_input_note::Bytes::Verified(self.data, self.hash)
        }
    }
    pub fn racy(&self) -> bool {
        self.hash == 0 && (self.stable || bald_input_name::changed_recently(&self.metadata))
    }
    /// Freeze a racy routing view before the parser consumes it. A private
    /// generation can then be hashed after linking without trusting mmap writes.
    pub fn capture(
        self,
        storage: &'source bald_input_storage::LinkStorage,
        required: bool,
    ) -> Self {
        if required && !self.stable && self.racy() {
            self.retain(storage)
        } else {
            self
        }
    }
    /// Preserve distinct source identities when a persistent pool shares bytes.
    pub fn retain<'a>(self, storage: &'a bald_input_storage::LinkStorage) -> Read<'a> {
        Read {
            stable: true,
            data: storage.with_arena(|arena| arena.aligned_copy(self.data)),
            hash: self.hash,
            metadata: self.metadata,
        }
    }
}
impl<'a> Snapshots<'a> {
    /// `notes` is the authenticated manifest of the currently loaded main cache.
    pub fn open(cache: &Path, notes: &'a [u8], offset: usize) -> Option<Self> {
        let decoded = DecodedCacheNotes::decode(notes, offset)?;
        if decoded.counts.notes < MIN_FILES {
            return None;
        }
        let (words, entries, _records, _complete) = pool::load(&path(cache))?;
        let mut current = FxHashMap::default();
        let mut bytes = 0usize;
        for note in decoded.into_notes() {
            if current.contains_key(note.path) {
                return None;
            }
            if note.size <= MAX_ITEM as u64
                && note.content_hash != 0
                && entries.contains_key(&note.content_hash)
                && current.len() < MAX_RECORDS
            {
                bytes = bytes.saturating_add(note.size as usize);
                if current.insert(note.path, note).is_some() {
                    return None;
                }
            }
        }
        if current.len() < MIN_FILES / 2 || bytes < MIN_BYTES / 2 {
            return None;
        }
        Some(Self {
            words,
            entries,
            #[cfg(target_os = "linux")]
            records: _records,
            #[cfg(target_os = "linux")]
            complete: _complete,
            notes: current,
            hits: AtomicUsize::new(0),
        })
    }
    pub fn read(&self, name: &str, disk: &Path) -> Option<Read<'_>> {
        let note = self.notes.get(name)?;
        if note.stamp == 0 {
            return None;
        }
        let data = self.bytes(note.size, note.content_hash)?;
        let metadata = std::fs::metadata(disk).ok()?;
        let time = note_time(&metadata);
        if !metadata.is_file()
            || metadata.len() != note.size
            || changed_recently(&metadata)
            || time.mtime_ns != note.mtime_ns
            || time.stamp != note.stamp
        {
            return None;
        }
        self.hits.fetch_add(1, Ordering::Relaxed);
        Some(Read {
            stable: false,
            data,
            metadata,
            hash: note.content_hash,
        })
    }
    fn bytes(&self, size: u64, hash: u64) -> Option<&[u8]> {
        let entry = self.entries.get(&hash)?;
        if entry.bytes.len() as u64 != size {
            return None;
        }
        let bytes = bytemuck::cast_slice::<u64, u8>(&self.words).get(entry.bytes.clone())?;
        (*entry.hash.get_or_init(|| probe_hash(bytes)) == hash).then_some(bytes)
    }
    pub fn hits(&self) -> usize {
        self.hits.load(Ordering::Relaxed)
    }
}
pub fn path(cache: &Path) -> PathBuf {
    let mut name = cache.as_os_str().to_owned();
    name.push(".inputs");
    PathBuf::from(name)
}
fn native(data: &[u8]) -> bool {
    (64..=MAX_ITEM).contains(&data.len())
        && data.get(..6) == Some(b"\x7fELF\x02\x01")
        && data.get(16..20) == Some(&[1, 0, 62, 0])
}
#[cfg(all(test, target_os = "linux"))]
mod tests;
