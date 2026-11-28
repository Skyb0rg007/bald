use bald_binary_read::endian::{ByteOrder, Le};
use bald_pe_write_headers::write_dependent_load_flags;

#[test]
fn zero_flag_preserves_object_configuration_in_both_header_widths() {
    for (pe32, field) in [(true, 0x36), (false, 0x4e)] {
        let mut image = vec![0; 0x80];
        Le::put_at::<u32>(&mut image, 0, 0x80u32);
        Le::put_at::<u16>(&mut image, field, 0x4000u16);
        assert_eq!(write_dependent_load_flags(&mut image, Some(0), 0, pe32), None);
        assert_eq!(&image[field..field + 2], &0x4000u16.to_le_bytes());
        assert_eq!(write_dependent_load_flags(&mut image, Some(0), 0x800, pe32), None);
        assert_eq!(&image[field..field + 2], &0x800u16.to_le_bytes());
    }
}
