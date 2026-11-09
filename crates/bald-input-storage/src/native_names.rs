use super::LinkStorage;

/// An archive index's copied bytes and its names' `(offset, length)` spans.
pub type ArchiveSpans<'a> = (&'a [u8], &'a [(u32, u32)]);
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
            [bytes.as_ptr() as usize, len, spans.as_ptr() as usize, if indexed { spans.len() } else { usize::MAX }]
        });
        self.parse.archive_symbols.get_or_init(Default::default).lock().unwrap().insert(path.to_owned(), stored);
    }
    /// Note a GNU index's `names`, which with their NULs fill `run` exactly.
    /// One copy of the run serves them all, made in parallel when large.
    pub fn note_archive_index(&self, path: &str, names: &[&[u8]], run: &[u8]) {
        use rayon::prelude::*;
        const CHUNK: usize = 1 << 20;
        let base = run.as_ptr() as usize;
        let Ok(len) = u32::try_from(run.len()) else {
            return self.note_archive_symbols(path, names.to_vec());
        };
        debug_assert_eq!(names.iter().map(|name| name.len() + 1).sum::<usize>(), run.len());
        let stored = self.with_arena(|arena| {
            let bytes = arena.alloc(run.len());
            if run.len() >= 4 * CHUNK {
                (bytes.par_chunks_mut(CHUNK).zip(run.par_chunks(CHUNK)))
                    .for_each(|(to, from)| to.copy_from_slice(from));
            } else {
                bytes.copy_from_slice(run);
            }
            let spans: Vec<(u32, u32)> = (names.par_iter().with_min_len(4096))
                .filter(|name| !name.is_empty())
                .map(|name| ((name.as_ptr() as usize - base) as u32, name.len() as u32))
                .collect();
            let spans: &[(u32, u32)] = arena.copy_slice(&spans);
            [bytes.as_ptr() as usize, len as usize, spans.as_ptr() as usize, spans.len()]
        });
        self.parse.archive_symbols.get_or_init(Default::default).lock().unwrap().insert(path.to_owned(), stored);
    }
    /// The copy of an archive's index and its non-empty names' spans in it,
    /// when they were recorded.
    pub fn archive_symbol_spans<'a>(&'a self, path: &str) -> Option<ArchiveSpans<'a>> {
        let [address, len, spans, count] = *self.parse.archive_symbols.get()?.lock().unwrap().get(path)?;
        if count == usize::MAX || len == 0 {
            return None;
        }
        // SAFETY: `note_archive_symbols` or `note_archive_index` copied `len`
        // bytes and `count` spans into this storage's arena, which keeps
        // them in place, unchanged, until the storage is dropped.
        unsafe {
            Some((
                std::slice::from_raw_parts(address as *const u8, len),
                std::slice::from_raw_parts(spans as *const (u32, u32), count),
            ))
        }
    }
    /// Whether `archive_symbols(path)` has names to return.
    pub fn has_archive_symbols(&self, path: &str) -> bool {
        self.parse.archive_symbols.get().is_some_and(|map| map.lock().unwrap().contains_key(path))
    }
    pub fn archive_symbols<'a>(&'a self, path: &str) -> Option<Vec<&'a [u8]>> {
        let [address, len, spans, count] = *self.parse.archive_symbols.get()?.lock().unwrap().get(path)?;
        if len == 0 {
            return Some(Vec::new());
        }
        // SAFETY: `note_archive_symbols` copied these `len` bytes into this
        // storage's arena, which keeps every allocation in place, unchanged,
        // until the storage is dropped; the result borrows the storage.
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
