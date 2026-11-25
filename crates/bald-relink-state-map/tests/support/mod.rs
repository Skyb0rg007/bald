pub fn id(bytes: &[u8]) -> [u8; 16] {
    let mut key = bald_relink_reuse::Key::default();
    key.bytes(b"bald-sparse-state");
    key.bytes(bytes);
    key.finish()
}
