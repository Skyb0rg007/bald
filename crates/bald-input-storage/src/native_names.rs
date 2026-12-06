use super::LinkStorage;

/// An archive index's copied bytes and its names' `(offset, length)` spans.
pub type ArchiveSpans<'a> = (&'a [u8], &'a [(u32, u32)]);
/// Reads a GNU index (`body`, 64-bit when `wide`): its names in order and
/// the run of bytes they and their NULs fill.
pub type GnuIndexReader = for<'a> fn(&'a [u8], bool) -> Option<(Vec<&'a [u8]>, &'a [u8])>;
/// The count marking an index recorded but not yet read.
const UNREAD: usize = usize::MAX - 1;
impl LinkStorage {
    /// Register only native names; ordinary links never initialize this table.
    pub fn note_native_name(&self, name: &str, bytes: Vec<u8>, archive_len: usize) {
        self.parse
            .native_names
            .get_or_init(Default::default)
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(bald_input_origin::native::register(name, bytes, archive_len));
    }
    pub fn note_thin_member(&self, name: &str, bytes: Vec<u8>, archive_len: usize, path: Vec<u8>) {
        self.parse
            .native_names
            .get_or_init(Default::default)
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(bald_input_origin::native::register_thin_member(name, bytes, archive_len, path));
    }
    /// Preserve an archive's physical coordinate without changing its display name.
    pub fn note_lto_archive_member(&self, name: &str, archive_len: usize, offset: usize) {
        self.parse
            .native_names
            .get_or_init(Default::default)
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(bald_input_origin::native::register_lto_member(name, archive_len, offset));
    }
    #[inline]
    pub fn has_native_name(&self, name: &str) -> bool {
        self.parse.native_names.get().is_some() && bald_input_origin::native::get(name).is_some()
    }
}

impl LinkStorage {
    pub fn note_archive_symbols(&self, path: &str, names: Vec<&[u8]>) {
        // Copy the names, each followed by a NUL, into the arena once; later
        // readers borrow that copy instead of copying again. Record where
        // each non-empty name lies, so readers need not search for NULs.
        let len: usize = names.iter().map(|name| name.len() + 1).sum();
        let mut spans = Vec::with_capacity(if u32::try_from(len).is_ok() { names.len() } else { 0 });
        let stored = self.with_arena(|arena| {
            let bytes = arena.alloc(len);
            let mut at = 0;
            for name in &names {
                if !name.is_empty() && spans.capacity() != 0 {
                    spans.push((at as u32, name.len() as u32));
                }
                bytes[at..at + name.len()].copy_from_slice(name);
                at += name.len();
                bytes[at] = 0;
                at += 1;
            }
            let spans: &[(u32, u32)] = arena.copy_slice(&spans);
            let indexed = u32::try_from(len).is_ok();
            [bytes.as_ptr() as usize, len, spans.as_ptr() as usize, if indexed { spans.len() } else { usize::MAX }, 0]
        });
        self.parse.archive_symbols.get_or_init(Default::default).lock().unwrap().insert(path.to_owned(), stored);
    }
    /// Note a GNU index (`body`, 64-bit when `wide`) without reading it:
    /// only links whose symbol order is observable read the names, with
    /// `read`, on first use. `body` is the archive's own bytes, mapped for
    /// the whole link.
    pub fn note_archive_index<'link>(&'link self, path: &str, body: &'link [u8], wide: bool, read: GnuIndexReader) {
        let entry = [body.as_ptr() as usize, body.len(), usize::from(wide), UNREAD, read as usize];
        self.parse.archive_symbols.get_or_init(Default::default).lock().unwrap().insert(path.to_owned(), entry);
    }
    /// An archive's recorded index entry, reading a deferred GNU index now;
    /// `None` for an index that does not read, as if never noted. The map
    /// is not locked while reading: the reader runs Rayon tasks, and a
    /// thread waiting on them may run one that asks for an index too.
    fn archive_entry(&self, path: &str) -> Option<[usize; 4]> {
        let map = self.parse.archive_symbols.get()?;
        let entry = *map.lock().unwrap().get(path)?;
        if entry[3] != UNREAD {
            return Some([entry[0], entry[1], entry[2], entry[3]]);
        }
        // SAFETY: `note_archive_index` stored a `GnuIndexReader` and the
        // address and length of bytes the link keeps mapped until the
        // storage is dropped.
        let (read, body) = unsafe {
            (
                std::mem::transmute::<usize, GnuIndexReader>(entry[4]),
                std::slice::from_raw_parts(entry[0] as *const u8, entry[1]),
            )
        };
        let read = read(body, entry[2] != 0).map(|(names, run)| self.index_spans(&names, run));
        let mut map = map.lock().unwrap();
        match read {
            // Another reader may have finished first; both read the same.
            Some(entry) => {
                map.insert(path.to_owned(), entry);
                Some([entry[0], entry[1], entry[2], entry[3]])
            }
            None => {
                map.remove(path);
                None
            }
        }
    }
    /// `names`, which with their NULs fill `run` exactly, as spans of `run`.
    fn index_spans(&self, names: &[&[u8]], run: &[u8]) -> [usize; 5] {
        use rayon::prelude::*;
        let base = run.as_ptr() as usize;
        let Ok(len) = u32::try_from(run.len()) else {
            return [base, run.len(), 0, usize::MAX, 0];
        };
        debug_assert_eq!(names.iter().map(|name| name.len() + 1).sum::<usize>(), run.len());
        self.with_arena(|arena| {
            let spans: Vec<(u32, u32)> = (names.par_iter().with_min_len(4096))
                .filter(|name| !name.is_empty())
                .map(|name| ((name.as_ptr() as usize - base) as u32, name.len() as u32))
                .collect();
            let spans: &[(u32, u32)] = arena.copy_slice(&spans);
            [base, len as usize, spans.as_ptr() as usize, spans.len(), 0]
        })
    }
    /// The copy of an archive's index and its non-empty names' spans in it,
    /// when they were recorded.
    pub fn archive_symbol_spans<'a>(&'a self, path: &str) -> Option<ArchiveSpans<'a>> {
        let [address, len, spans, count] = self.archive_entry(path)?;
        if count == usize::MAX || len == 0 {
            return None;
        }
        // SAFETY: `note_archive_symbols` copied `len` bytes and `count` spans
        // into this storage's arena, or `index_spans` recorded spans of mapped
        // index bytes; both stay in place, unchanged, until the storage is dropped.
        unsafe {
            Some((
                std::slice::from_raw_parts(address as *const u8, len),
                std::slice::from_raw_parts(spans as *const (u32, u32), count),
            ))
        }
    }
    pub fn has_archive_symbols(&self, path: &str) -> bool {
        self.archive_entry(path).is_some()
    }
    pub fn archive_symbols<'a>(&'a self, path: &str) -> Option<Vec<&'a [u8]>> {
        let [address, len, spans, count] = self.archive_entry(path)?;
        if len == 0 {
            return Some(Vec::new());
        }
        // SAFETY: as in `archive_symbol_spans`; the result borrows the storage.
        let bytes: &'a [u8] = unsafe { std::slice::from_raw_parts(address as *const u8, len) };
        if count != usize::MAX {
            // SAFETY: as above, for the `count` spans recorded with the copy.
            let spans: &'a [(u32, u32)] = unsafe { std::slice::from_raw_parts(spans as *const (u32, u32), count) };
            return Some(spans.iter().map(|&(at, len)| &bytes[at as usize..at as usize + len as usize]).collect());
        }
        // The NUL-terminated names, skipping empty ones.
        let mut names = Vec::new();
        let mut rest = bytes;
        while !rest.is_empty() {
            let end = bald_byte_search::find(0, rest).unwrap_or(rest.len());
            if end != 0 {
                names.push(&rest[..end]);
            }
            rest = rest.get(end + 1..).unwrap_or(&[]);
        }
        Some(names)
    }
}
