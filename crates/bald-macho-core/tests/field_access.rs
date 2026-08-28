use bald_macho_core::{read_field, write_field};

#[test]
fn relocation_fields_support_every_encoded_width() {
    let mut bytes = [0u8; 15];
    for (offset, width, value) in [
        (0, 1, 0x12),
        (1, 2, 0x3456),
        (3, 4, 0x789a_bcde),
        (7, 8, 0x0123_4567_89ab_cdef),
    ] {
        write_field(&mut bytes, offset, width, value);
        assert_eq!(read_field(&bytes, offset, width), value);
    }
}
