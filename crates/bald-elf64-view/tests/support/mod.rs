use bald_binary_read::endian::{ByteOrder, Le};
pub fn image(names: &[u8], offset: u32) -> Vec<u8> {
    let mut bytes = vec![0; 192 + names.len()];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    Le::put_at(&mut bytes, 16, 1u16);
    Le::put_at(&mut bytes, 20, 1u32);
    Le::put_at(&mut bytes, 40, 64u64);
    Le::put_at(&mut bytes, 52, 64u16);
    Le::put_at(&mut bytes, 58, 64u16);
    Le::put_at(&mut bytes, 60, 2u16);
    Le::put_at(&mut bytes, 62, 1u16);
    Le::put_at::<u32>(&mut bytes, 64, offset);
    Le::put_at(&mut bytes, 132, 3u32);
    Le::put_at(&mut bytes, 152, 192u64);
    Le::put_at(&mut bytes, 160, names.len() as u64);
    bytes[192..].copy_from_slice(names);
    bytes
}
