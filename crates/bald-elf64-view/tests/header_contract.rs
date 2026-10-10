use bald_elf64_view::Elf64View;

fn image() -> Vec<u8> {
    let mut bytes = vec![0; 193];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    bytes[16..18].copy_from_slice(&1u16.to_le_bytes());
    bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
    bytes[40..48].copy_from_slice(&64u64.to_le_bytes());
    bytes[52..54].copy_from_slice(&64u16.to_le_bytes());
    bytes[58..60].copy_from_slice(&64u16.to_le_bytes());
    bytes[60..62].copy_from_slice(&2u16.to_le_bytes());
    bytes[62..64].copy_from_slice(&1u16.to_le_bytes());
    bytes[132..136].copy_from_slice(&3u32.to_le_bytes());
    bytes[152..160].copy_from_slice(&192u64.to_le_bytes());
    bytes[160..168].copy_from_slice(&1u64.to_le_bytes());
    bytes
}

#[test]
fn rejects_invalid_identification_version() {
    for version in [0, 2, 255] {
        let mut bytes = image();
        bytes[6] = version;
        assert!(Elf64View::parse(&bytes).is_err());
    }
}
#[test]
fn rejects_invalid_header_version() {
    for version in [0u32, 2, u32::MAX] {
        let mut bytes = image();
        bytes[20..24].copy_from_slice(&version.to_le_bytes());
        assert!(Elf64View::parse(&bytes).is_err());
    }
}
#[test]
fn rejects_wrong_declared_header_size() {
    for size in [0u16, 52, 63, 65] {
        let mut bytes = image();
        bytes[52..54].copy_from_slice(&size.to_le_bytes());
        assert!(Elf64View::parse(&bytes).is_err());
    }
}
#[test]
fn absent_section_name_table_is_valid() {
    let mut bytes = image();
    bytes[62..64].fill(0);
    let view = Elf64View::parse(&bytes).unwrap();
    assert_eq!(
        view.section_name(view.section(1).unwrap()),
        Some(b"".as_slice())
    );
}
#[test]
fn empty_section_table_is_valid() {
    let mut bytes = image();
    bytes.truncate(64);
    bytes[40..48].fill(0);
    bytes[60..64].fill(0);
    assert_eq!(Elf64View::parse(&bytes).unwrap().section_count(), 0);
}
#[test]
fn section_count_needs_a_section_table_offset() {
    let mut bytes = image();
    bytes[40..48].fill(0);
    bytes[62..64].fill(0);
    assert!(Elf64View::parse(&bytes).is_err());
}
