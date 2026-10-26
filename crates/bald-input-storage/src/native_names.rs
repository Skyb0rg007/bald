use super::LinkStorage;
impl LinkStorage {
    /// Cold GNU script registrations share the native-name lifetime table.
    pub fn note_registered_name(&self, name: &str, bytes: Vec<u8>, registration: Vec<u8>) {
        self.note_registered_archive(name, bytes, 0, registration);
    }
    pub fn note_registered_archive(
        &self,
        name: &str,
        bytes: Vec<u8>,
        archive_len: usize,
        registration: Vec<u8>,
    ) {
        self.parse
            .native_names
            .get_or_init(Default::default)
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(bald_input_origin::native::register_input(
                name,
                bytes,
                archive_len,
                Some(registration),
            ));
    }
    pub fn input_registration(&self, name: &str) -> Option<Vec<u8>> {
        self.parse.native_names.get()?;
        bald_input_origin::native::get(name)?.registration.clone()
    }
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
    #[inline]
    pub fn has_native_name(&self, name: &str) -> bool {
        self.parse.native_names.get().is_some() && bald_input_origin::native::get(name).is_some()
    }
}
