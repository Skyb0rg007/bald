use bald_binary_read::endian::{ByteOrder, Le};
use bald_input_fingerprint::fingerprint;

fn minimal_elf64(shentsize: u16) -> Vec<u8> {
    let mut data = vec![0; 64 + 2 * 64 + 1];
    data[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    Le::put_at(&mut data, 20, 1u32);
    Le::put_at(&mut data, 52, 64u16);
    Le::put_at(&mut data, 16, 1u16);
    Le::put_at(&mut data, 18, 62u16);
    data[0x28..0x30].copy_from_slice(&(64u64).to_le_bytes());
    data[0x3a..0x3c].copy_from_slice(&shentsize.to_le_bytes());
    data[0x3c..0x3e].copy_from_slice(&(2u16).to_le_bytes());
    data[0x3e..0x40].copy_from_slice(&(1u16).to_le_bytes());
    let shstr = 64 + 64;
    Le::put_at(&mut data, shstr + 4, 3u32);
    Le::put_at(&mut data, shstr + 24, 192u64);
    Le::put_at(&mut data, shstr + 32, 1u64);
    data
}

#[test]
fn accepts_fixed_width_elf64_section_headers() {
    assert!(fingerprint(&minimal_elf64(64)).is_some());
}

#[test]
fn rejects_wrong_elf64_section_header_size() {
    assert!(fingerprint(&minimal_elf64(32)).is_none());
}
