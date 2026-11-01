use bald_input_parse::parse_object;
use bald_input_storage::LinkStorage;

fn object(kind: u32, alignment: u64) -> Vec<u8> {
    let mut bytes = vec![0; 192];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    bytes[16..18].copy_from_slice(&1u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&62u16.to_le_bytes());
    bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
    bytes[40..48].copy_from_slice(&64u64.to_le_bytes());
    bytes[52..54].copy_from_slice(&64u16.to_le_bytes());
    bytes[58..60].copy_from_slice(&64u16.to_le_bytes());
    bytes[60..62].copy_from_slice(&2u16.to_le_bytes());
    bytes[132..136].copy_from_slice(&kind.to_le_bytes());
    bytes[152..160].copy_from_slice(&192u64.to_le_bytes());
    bytes[176..184].copy_from_slice(&alignment.to_le_bytes());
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
