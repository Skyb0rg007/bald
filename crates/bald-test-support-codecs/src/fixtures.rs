//! Small deterministic input builders for parser tests.

pub fn archive_member(archive: &mut Vec<u8>, name: &str, body: &[u8]) {
    let header = format!(
        "{name:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
        0,
        0,
        0,
        0,
        body.len()
    );
    assert_eq!(header.len(), 60);
    archive.extend_from_slice(header.as_bytes());
    archive.extend_from_slice(body);
    if !body.len().is_multiple_of(2) {
        archive.push(b'\n');
    }
}

pub fn xorshift(mut state: u64) -> impl FnMut() -> u64 {
    move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    }
}

/// Minimal ARM64 object in a universal container at an odd byte offset.
pub fn odd_macho_object() -> Vec<u8> {
    let header: Vec<_> = [0xfeed_facfu32, 0x0100_000c, 0, 1, 0, 0, 0, 0]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
    let mut file: Vec<_> = [
        0xcafe_babeu32,
        1,
        0x0100_000c,
        0,
        0x1001,
        header.len() as u32,
        0,
    ]
    .into_iter()
    .flat_map(u32::to_be_bytes)
    .collect();
    file.resize(0x1001, 0);
    file.extend_from_slice(&header);
    file
}
