use bald_binary_read::endian::{ByteOrder, Le};
pub fn put16(bytes: &mut [u8], at: usize, value: u16) {
    Le::put_at::<u16>(bytes, at, value);
}

pub fn put32(bytes: &mut [u8], at: usize, value: u32) {
    Le::put_at::<u32>(bytes, at, value);
}

pub fn put64(bytes: &mut [u8], at: usize, value: u64) {
    Le::put_at::<u64>(bytes, at, value);
}
