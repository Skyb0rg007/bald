use bald_input_fingerprint::fingerprint;

fn minimal_elf64(shentsize: u16) -> Vec<u8> {
    let mut data = vec![0; 64 + 2 * 64 + 1];
    data[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    data[20..24].copy_from_slice(&1u32.to_le_bytes());
    data[52..54].copy_from_slice(&64u16.to_le_bytes());
    data[16..18].copy_from_slice(&(1u16).to_le_bytes());
    data[18..20].copy_from_slice(&(62u16).to_le_bytes());
    data[0x28..0x30].copy_from_slice(&(64u64).to_le_bytes());
    data[0x3a..0x3c].copy_from_slice(&shentsize.to_le_bytes());
    data[0x3c..0x3e].copy_from_slice(&(2u16).to_le_bytes());
    data[0x3e..0x40].copy_from_slice(&(1u16).to_le_bytes());
    let shstr = 64 + 64;
    data[shstr + 4..shstr + 8].copy_from_slice(&3u32.to_le_bytes());
    data[shstr + 24..shstr + 32].copy_from_slice(&(192u64).to_le_bytes());
    data[shstr + 32..shstr + 40].copy_from_slice(&(1u64).to_le_bytes());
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
