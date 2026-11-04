use super::LinkStorage;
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
        // Each name followed by a NUL, copied a name at a time.
        let mut bytes = Vec::with_capacity(names.iter().map(|name| name.len() + 1).sum());
        for name in names {
            bytes.extend_from_slice(name);
            bytes.push(0);
        }
        self.parse.archive_symbols.get_or_init(Default::default).lock().unwrap().insert(path.to_owned(), bytes);
    }
    pub fn archive_symbols<'a>(&'a self, path: &str) -> Option<Vec<&'a [u8]>> {
        let map = self.parse.archive_symbols.get()?.lock().unwrap();
        let names = map.get(path)?;
        Some(self.with_arena(|arena| {
            let bytes = arena.alloc(names.len());
            bytes.copy_from_slice(names);
            let bytes: &'a [u8] = bytes;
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
            names
        }))
    }
}
