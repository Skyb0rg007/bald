use bald_binary_read::endian::{ByteOrder, Le};
mod support;

use bald_elf64_view::Elf64View;

fn image() -> Vec<u8> {
    support::image(b"\0", 0)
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
        Le::put_at::<u32>(&mut bytes, 20, version);
        assert!(Elf64View::parse(&bytes).is_err());
    }
}
#[test]
fn rejects_wrong_declared_header_size() {
    for size in [0u16, 52, 63, 65] {
        let mut bytes = image();
        Le::put_at::<u16>(&mut bytes, 52, size);
        assert!(Elf64View::parse(&bytes).is_err());
    }
}
#[test]
fn absent_section_name_table_is_valid() {
    let mut bytes = image();
    bytes[62..64].fill(0);
    let view = Elf64View::parse(&bytes).unwrap();
    assert_eq!(view.section_name(view.section(1).unwrap()), Some(b"".as_slice()));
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
