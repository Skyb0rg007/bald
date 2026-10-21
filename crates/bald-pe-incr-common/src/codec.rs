//! Fixed-size, bounded arena rows in the authenticated PE derived store.
use crate::Arena;
use bald_cache_codec::Cursor;
pub fn encode(arena: Arena) -> Option<Vec<u8>> {
    if arena.capacity == 0
        || !arena.alignment.is_power_of_two()
        || arena.offset.checked_add(arena.capacity).is_none()
    {
        return None;
    }
    let mut bytes = b"PECOMAR1".to_vec();
    bytes.extend_from_slice(&arena.output.to_le_bytes());
    bytes.extend_from_slice(&[0; 4]);
    for word in [arena.offset, arena.capacity, arena.alignment] {
        bytes.extend_from_slice(&word.to_le_bytes());
    }
    Some(bytes)
}
pub fn decode(bytes: &[u8]) -> Option<Arena> {
    let mut c = Cursor::new(bytes);
    if c.take(8)? != b"PECOMAR1" {
        return None;
    }
    let output = u32::from_le_bytes(c.array()?);
    if c.array::<4>()? != [0; 4] {
        return None;
    }
    let arena = Arena {
        output,
        offset: c.word()?,
        capacity: c.word()?,
        alignment: c.word()?,
    };
    (c.is_done()
        && arena.capacity != 0
        && arena.alignment.is_power_of_two()
        && arena.offset.checked_add(arena.capacity).is_some())
    .then_some(arena)
}
