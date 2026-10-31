use bald_elf_abi::Shdr;
use bald_elf_types::{ELFCOMPRESS_ZLIB, ELFCOMPRESS_ZSTD, SHF_COMPRESSED, SHT_NOBITS};
use bald_input_decompress::{decompress_section, inflate};
use bald_input_storage::LinkStorage;

fn raw(size: u64, align: u64, reserved: u32) -> Vec<u8> {
    let mut raw = Vec::new();
    raw.extend_from_slice(&ELFCOMPRESS_ZLIB.to_le_bytes());
    raw.extend_from_slice(&reserved.to_le_bytes());
    raw.extend_from_slice(&size.to_le_bytes());
    raw.extend_from_slice(&align.to_le_bytes());
    raw.extend_from_slice(&[0x78, 0x9c, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01]);
    raw
}
fn rejected(raw: &[u8], section: Shdr) {
    assert!(decompress_section(&LinkStorage::new(), raw, &section, false, false, true).is_err());
}
fn section() -> Shdr {
    let mut section = Shdr {
        sh_name: 0,
        sh_type: 0,
        sh_flags: 0,
        sh_addr: 0,
        sh_offset: 0,
        sh_size: 0,
        sh_link: 0,
        sh_info: 0,
        sh_addralign: 0,
        sh_entsize: 0,
    };
    section.sh_type = 1;
    section.sh_flags = SHF_COMPRESSED;
    section
}
#[test]
fn compression_reserved_field_must_be_zero() {
    rejected(&raw(0, 1, 1), section());
}
#[test]
fn decompressed_alignment_must_be_a_power_of_two() {
    rejected(&raw(0, 3, 0), section());
}
#[test]
fn decompressed_alignment_cannot_exceed_the_linkers_limit() {
    rejected(&raw(0, 1 << 32, 0), section());
}
#[test]
fn nobits_sections_cannot_carry_compressed_bytes() {
    let mut section = section();
    section.sh_type = SHT_NOBITS;
    rejected(&raw(0, 1, 0), section);
}
#[test]
fn zstd_needs_a_frame_even_for_empty_output() {
    assert!(inflate(ELFCOMPRESS_ZSTD, 0, &[]).is_err());
}
#[test]
fn zero_and_unit_alignment_preserve_valid_empty_streams() {
    for align in [0, 1] {
        let storage = LinkStorage::new();
        let raw = raw(0, align, 0);
        let (data, actual) =
            decompress_section(&storage, &raw, &section(), false, false, true).unwrap();
        assert!(data.is_empty());
        assert_eq!(actual, align);
    }
}

/// A file widened from ELFCLASS32 keeps its Elf32_Chdr: type, size and
/// alignment as 32-bit words, the stream at byte 12.
#[test]
fn elf32_compression_header_is_twelve_bytes() {
    let mut raw = Vec::new();
    for word in [ELFCOMPRESS_ZLIB, 0, 4] {
        raw.extend_from_slice(&word.to_le_bytes());
    }
    raw.extend_from_slice(&[0x78, 0x9c, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01]);
    let storage = LinkStorage::new();
    let (data, align) = decompress_section(&storage, &raw, &section(), false, true, true).unwrap();
    assert!(data.is_empty());
    assert_eq!(align, 4);
    // Read as an Elf64_Chdr, the size word lands in ch_reserved.
    raw[4] = 1;
    assert!(decompress_section(&storage, &raw, &section(), false, false, true).is_err());
    assert!(decompress_section(&storage, &raw, &section(), false, true, true).is_err());
}
