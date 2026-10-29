use super::LinkStorage;
impl LinkStorage {
    /// Register only native names; ordinary links never initialize this table.
    pub fn note_native_name(&self, name: &str, bytes: Vec<u8>, archive_len: usize) {
        self.parse
            .native_names
            .get_or_init(Default::default)
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(bald_input_origin::native::register(
                name,
                bytes,
                archive_len,
            ));
    }
    /// Preserve an archive's physical coordinate without changing its display name.
    pub fn note_lto_archive_member(&self, name: &str, archive_len: usize, offset: usize) {
        self.parse
            .native_names
            .get_or_init(Default::default)
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(bald_input_origin::native::register_lto_member(
                name,
                archive_len,
                offset,
            ));
    }
    #[inline]
    pub fn has_native_name(&self, name: &str) -> bool {
        self.parse.native_names.get().is_some() && bald_input_origin::native::get(name).is_some()
    }
}
