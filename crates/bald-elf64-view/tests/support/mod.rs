pub fn image(names: &[u8], offset: u32) -> Vec<u8> {
    let mut bytes = vec![0; 192 + names.len()];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    bytes[16..18].copy_from_slice(&1u16.to_le_bytes());
    bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
    bytes[40..48].copy_from_slice(&64u64.to_le_bytes());
    bytes[52..54].copy_from_slice(&64u16.to_le_bytes());
    bytes[58..60].copy_from_slice(&64u16.to_le_bytes());
    bytes[60..62].copy_from_slice(&2u16.to_le_bytes());
    bytes[62..64].copy_from_slice(&1u16.to_le_bytes());
    bytes[64..68].copy_from_slice(&offset.to_le_bytes());
    bytes[132..136].copy_from_slice(&3u32.to_le_bytes());
    bytes[152..160].copy_from_slice(&192u64.to_le_bytes());
    bytes[160..168].copy_from_slice(&(names.len() as u64).to_le_bytes());
    bytes[192..].copy_from_slice(names);
    bytes
}
