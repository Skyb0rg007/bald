use bald_input_elf32::{transcode, transcode_summary};
use bald_input_storage::LinkStorage;

fn object(class: u8, be: bool) -> Vec<u8> {
    let size = if class == 1 { 52 } else { 64 };
    let shsize = if class == 1 { 40 } else { 64 };
    let mut data = vec![0; size + shsize];
    data[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', class, if be { 2 } else { 1 }, 1]);
    let put = |data: &mut [u8], off: usize, width: usize, value: u64| {
        let bytes = if be {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        };
        let range = if be { 8 - width..8 } else { 0..width };
        data[off..off + width].copy_from_slice(&bytes[range]);
    };
    put(&mut data, 16, 2, 1);
    put(&mut data, 20, 4, 1);
    put(
        &mut data,
        if class == 1 { 32 } else { 40 },
        if class == 1 { 4 } else { 8 },
        size as u64,
    );
    put(&mut data, if class == 1 { 40 } else { 52 }, 2, size as u64);
    put(
        &mut data,
        if class == 1 { 46 } else { 58 },
        2,
        shsize as u64,
    );
    put(&mut data, if class == 1 { 48 } else { 60 }, 2, 1);
    data
}
fn rejected(data: &[u8]) {
    let storage = LinkStorage::new();
    assert!(transcode(&storage, "bad.o", data).is_err());
    assert!(transcode_summary(&storage, "bad.o", data).is_err());
}

#[test]
fn invalid_ident_version_elf32_le() {
    let mut data = object(1, false);
    data[6] = 0;
    rejected(&data);
}

#[test]
fn invalid_header_version_elf32_le() {
    let mut data = object(1, false);
    data[20..24].fill(0);
    rejected(&data);
}

#[test]
fn invalid_header_size_elf32_le() {
    let mut data = object(1, false);
    data[40..42].fill(0);
    rejected(&data);
}

#[test]
fn overlapping_section_table_elf32_le() {
    let mut data = object(1, false);
    data[32..36].fill(0);
    data[32] = 8;
    rejected(&data);
}

#[test]
fn invalid_ident_version_elf32_be() {
    let mut data = object(1, true);
    data[6] = 0;
    rejected(&data);
}

#[test]
fn invalid_header_version_elf32_be() {
    let mut data = object(1, true);
    data[20..24].fill(0);
    rejected(&data);
}

#[test]
fn invalid_header_size_elf32_be() {
    let mut data = object(1, true);
    data[40..42].fill(0);
    rejected(&data);
}

#[test]
fn overlapping_section_table_elf32_be() {
    let mut data = object(1, true);
    data[32..36].fill(0);
    data[35] = 8;
    rejected(&data);
}

#[test]
fn invalid_ident_version_elf64_be() {
    let mut data = object(2, true);
    data[6] = 0;
    rejected(&data);
}

#[test]
fn invalid_header_version_elf64_be() {
    let mut data = object(2, true);
    data[20..24].fill(0);
    rejected(&data);
}

#[test]
fn invalid_header_size_elf64_be() {
    let mut data = object(2, true);
    data[52..54].fill(0);
    rejected(&data);
}

#[test]
fn overlapping_section_table_elf64_be() {
    let mut data = object(2, true);
    data[40..48].fill(0);
    data[47] = 8;
    rejected(&data);
}

#[test]
fn valid_endian_headers() {
    for (class, be) in [(1, false), (1, true), (2, true)] {
        let data = object(class, be);
        let storage = LinkStorage::new();
        assert!(transcode(&storage, "valid.o", &data).is_ok());
        assert!(transcode_summary(&storage, "valid.o", &data).is_ok());
    }
}
