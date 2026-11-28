use bald_binary_read::endian::{ByteOrder, Le};
use bald_input_parse::parse_object;
use bald_input_storage::LinkStorage;

fn object(kind: u32, alignment: u64) -> Vec<u8> {
    let mut bytes = vec![0; 192];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    Le::put_at(&mut bytes, 16, 1u16);
    Le::put_at(&mut bytes, 18, 62u16);
    Le::put_at(&mut bytes, 20, 1u32);
    Le::put_at(&mut bytes, 40, 64u64);
    Le::put_at(&mut bytes, 52, 64u16);
    Le::put_at(&mut bytes, 58, 64u16);
    Le::put_at(&mut bytes, 60, 2u16);
    Le::put_at::<u32>(&mut bytes, 132, kind);
    Le::put_at(&mut bytes, 152, 192u64);
    Le::put_at::<u64>(&mut bytes, 176, alignment);
    bytes
}
#[test]
fn nobits_alignment_cannot_be_non_power_of_two() {
    for alignment in [3, 7, 24] {
        let bytes = object(8, alignment);
        assert!(parse_object(&lld_storage(), "invalid.o", &bytes).is_err());
    }
}
#[test]
fn file_backed_alignment_cannot_be_non_power_of_two() {
    let bytes = object(1, 3);
    assert!(parse_object(&lld_storage(), "invalid.o", &bytes).is_err());
}
#[test]
fn zero_and_power_of_two_section_alignments_are_valid() {
    for alignment in [0, 1, 2, 16, 1 << 31] {
        let bytes = object(8, alignment);
        assert!(parse_object(&LinkStorage::new(), "valid.o", &bytes).is_ok());
    }
}

fn lld_storage() -> LinkStorage {
    let storage = LinkStorage::new();
    storage.validate_lld_inputs(true);
    storage
}
