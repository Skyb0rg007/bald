//! Complete foreign-input manifests after native membership/path changes.
use bald_input_cache_format::CacheHeader;
use bald_input_cache_notes::{CacheNoteRecord, DecodedCacheNotes, cache_notes_encoded_len, encode_cache_notes};
use bald_input_cache_state::CacheRead;
use bald_input_name::{NameHashContext, NoteTime, stable_input_name};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
#[derive(Clone)]
pub struct Note {
    pub path: String,
    pub size: u64,
    pub time: NoteTime,
    pub content_hash: u64,
}
enum Data {
    Owned(Vec<u8>),
    Mapped(memmap2::Mmap),
}
pub struct Source {
    data: Data,
    pub note: Note,
}
impl Source {
    pub fn bytes(&self) -> &[u8] {
        match &self.data {
            Data::Owned(bytes) => bytes,
            Data::Mapped(bytes) => bytes,
        }
    }
}
/// A newly selected external input, held for the complete native transaction.
pub fn read(path: &str) -> Option<Source> {
    use bald_input_cache_io::{open_stable_patch_candidate, read_stable_patch_candidate, stat_path};
    let (_, before) = stat_path(std::path::Path::new(path))?;
    let (data, time) = if before.size > 4 << 20 {
        let (file, time) = open_stable_patch_candidate(path, before)?;
        // SAFETY: a read-only regular input mapping, retained for all uses.
        // Check its identity again after hashing, as for other native inputs.
        (Data::Mapped(unsafe { memmap2::Mmap::map(&file).ok()? }), time)
    } else {
        let (bytes, time) = read_stable_patch_candidate(path, before, before.size)?;
        (Data::Owned(bytes), time)
    };
    let mut source = Source { data, note: Note { path: path.into(), size: before.size, time, content_hash: 0 } };
    source.note.content_hash = match &source.data {
        Data::Owned(bytes) => bald_input_fingerprint::probe_hash(bytes),
        Data::Mapped(_) => bald_input_fingerprint::UNKNOWN_CONTENT_HASH,
    };
    if stat_path(std::path::Path::new(path))?.1 != before {
        return None;
    }
    Some(source)
}
/// A rebuilt manifest: the cache's header and the notes that follow its
/// tables at `tail`. The tables between them are left as they are.
pub struct Plan {
    head: Vec<u8>,
    notes: Vec<u8>,
    tail: usize,
}
impl Plan {
    pub fn notes(&self) -> (&[u8], usize) {
        (&self.notes, self.tail)
    }
    /// The cache stays disowned, and both argument routes invalid, until the
    /// caller publishes its new revision, argument hashes and, last, the
    /// output identity.
    pub fn write(&self, file: &File) -> std::io::Result<()> {
        use bald_input_cache_io::write_all_at;
        write_all_at(file, &self.notes, self.tail as u64)?;
        write_all_at(file, &self.head, 0)
    }
}
pub fn prepare(
    cache: CacheRead<'_>,
    repairs: &[(usize, Vec<u8>)],
    direct: &[&str],
    removed: &[String],
    extra: &[Note],
) -> Option<Plan> {
    let loaded = cache.loaded()?;
    let path = cache.cache_path()?;
    let file = bald_input_cache_io::open_loaded_cache(path, loaded.file)?;
    // SAFETY: a read-only view of the cache this link holds the lock of,
    // dropped before the commit writes it. (Reading all of a 24 MB cache
    // took a third of a ripgrep re-place's 16 ms commit, writing it back
    // the rest.)
    let data = unsafe { memmap2::Mmap::map(&file) }.ok()?;
    bald_input_cache_io::open_loaded_cache(path, loaded.file)?;
    rebuild(&data, repairs, direct, removed, extra)
}
fn rebuild(
    data: &[u8],
    repairs: &[(usize, Vec<u8>)],
    direct: &[&str],
    removed: &[String],
    extra: &[Note],
) -> Option<Plan> {
    let mut header = CacheHeader::decode(data)?;
    // Thin archives can retain parse/index records even in PE caches.
    // Keep every table and payload before the old trailing manifest fixed.
    let tail = header.notes_offset;
    if tail < CacheHeader::data_offset(header.entry_count)? {
        return None;
    }
    let end = header.notes_offset.checked_add(header.notes_len)?;
    let patch = CacheHeader::notes_check_patch(data.get(header.notes_offset..end)?);
    if data.get(patch.offset()..patch.offset() + patch.bytes().len())? != patch.bytes() {
        return None;
    }
    let mut old_notes = data.get(header.notes_offset..end)?.to_vec();
    for (at, bytes) in repairs {
        let end_at = at.checked_add(bytes.len())?;
        if *at < header.notes_offset || end_at > end {
            return None;
        }
        old_notes.get_mut(*at - header.notes_offset..end_at - header.notes_offset)?.copy_from_slice(bytes);
    }
    let mut current = BTreeMap::new();
    for &path in direct {
        let name = stable_input_name(path).into_owned();
        if let Some(old) = current.insert(name, path)
            && (old != path || path.ends_with(".rcgu.o"))
        {
            return None;
        }
    }
    let removed: BTreeSet<_> = removed.iter().map(String::as_str).collect();
    let decoded = DecodedCacheNotes::decode(&old_notes, header.notes_offset)?;
    let mut cursor = decoded.cursor;
    let recorded = (0..decoded.counts.notes).map(|_| cursor.next_note()).collect::<Option<Vec<_>>>()?;
    let misses = (0..decoded.counts.misses).map(|_| cursor.next_path().map(|p| p.path)).collect::<Option<Vec<_>>>()?;
    let old_direct = (0..decoded.counts.direct_inputs)
        .map(|_| cursor.next_path().map(|p| p.path))
        .collect::<Option<BTreeSet<_>>>()?;
    if !cursor.is_finished() {
        return None;
    }
    let mut notes = BTreeMap::new();
    for note in recorded {
        let direct = old_direct.contains(note.path);
        let name = stable_input_name(note.path);
        if direct && removed.contains(name.as_ref()) {
            continue;
        }
        let path = if direct { current.get(name.as_ref()).copied().unwrap_or(note.path) } else { note.path }.to_owned();
        if notes
            .insert(
                path.clone(),
                Note {
                    path,
                    size: note.size,
                    time: NoteTime { mtime_ns: note.mtime_ns, stamp: note.stamp },
                    content_hash: note.content_hash,
                },
            )
            .is_some()
        {
            return None;
        }
    }
    for note in extra {
        let mut note = note.clone();
        if let Some(old) = notes.get(&note.path) {
            if old.size != note.size || old.time.mtime_ns != note.time.mtime_ns || old.content_hash != note.content_hash
            {
                return None;
            }
            if old.time.stamp != note.time.stamp {
                // Two stable reads can straddle the racy-timestamp window.
                // Keep its conservative zero stamp so the next link hashes
                // again; two different settled stamps remain a refusal.
                if (old.time.stamp != 0 && note.time.stamp != 0)
                    || note.content_hash == bald_input_fingerprint::UNKNOWN_CONTENT_HASH
                {
                    return None;
                }
                note.time.stamp = 0;
            }
        }
        notes.insert(note.path.clone(), note);
    }
    let length = cache_notes_encoded_len(notes.keys(), misses.iter(), direct.iter())?;
    let mut encoded = vec![0; length];
    encode_cache_notes(
        notes.values().map(|n| CacheNoteRecord {
            path: &n.path,
            size: n.size,
            time: n.time,
            content_hash: n.content_hash,
        }),
        misses.iter(),
        direct.iter(),
        &mut encoded,
    )?;
    let keys = NameHashContext::default();
    if !keys.install(&CacheHeader::decode_name_hash_keys(data)?) {
        return None;
    }
    let mut head = data.get(..CacheHeader::DATA_START)?.to_vec();
    header.notes_offset = tail;
    header.notes_len = length;
    header.args_hash = 0;
    header.rename_args_hash = 0;
    header.output = header.output.disowned();
    header.encode_prefix(keys.keys(), &mut head, data.len().max(tail.checked_add(length)?));
    let check = CacheHeader::notes_check_patch(&encoded);
    head.get_mut(check.offset()..check.offset() + check.bytes().len())?.copy_from_slice(check.bytes());
    Some(Plan { head, notes: encoded, tail })
}
#[cfg(test)]
mod tests;
