use bald_binary_read::endian::{ByteOrder, Le};
pub fn word(bytes: &[u8], at: usize) -> usize {
    Le::get_at::<u32>(bytes, at) as usize
}
