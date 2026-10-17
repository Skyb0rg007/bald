//! Independent PE candidate content and relocation-shape analysis.
use bald_coff::CoffObject;
use bald_relink_reuse::{Key, Session};
pub fn seed(
    session: Option<&Session>,
    object: &CoffObject<'_>,
    si: usize,
    build: impl FnOnce() -> u64,
) -> u64 {
    let Some(session) = session else {
        return build();
    };
    let header = &object.sections[si];
    let mut key = Key::default();
    key.bytes(b"pe-icf-candidate-v1");
    key.word(object.header.machine as u64);
    key.bytes(object.section_name_at(si));
    key.word(header.characteristics as u64);
    key.word(header.virtual_size as u64);
    key.word(header.size_of_raw_data as u64);
    key.bytes(object.section_data(header));
    for relocation in object.relocs(si) {
        key.word(relocation.virtual_address as u64);
        key.word(relocation.rtype as u64);
    }
    let key = key.finish();
    if let Some(bytes) = session.probe_plan("icf-candidates", key)
        && let Ok(word) = <[u8; 8]>::try_from(bytes.as_ref())
    {
        let seed = u64::from_le_bytes(word);
        session.accept_plan("icf-candidates", key, bytes);
        return seed;
    }
    let seed = build();
    session.record(key, &seed.to_le_bytes());
    seed
}
