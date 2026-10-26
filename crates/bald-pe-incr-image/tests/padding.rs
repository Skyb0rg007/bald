use bald_pe_incr_image::image::Image;

#[test]
fn instruction_fill_preserves_phase_across_pages_and_partial_words() {
    let original = vec![0x42; 8200];
    let trap = 0xd420_0020u32.to_le_bytes();
    for start in [0, 1, 2, 3, 4093, 4094, 4095, 4096] {
        let mut image = Image::new(&original);
        image.fill_word(start, 17, trap).unwrap();
        let bytes = image.read(0, original.len()).unwrap();
        assert_eq!(&bytes[..start], &original[..start]);
        assert_eq!(&bytes[start + 17..], &original[start + 17..]);
        for i in start..start + 17 {
            assert_eq!(bytes[i], trap[i & 3]);
        }
        assert!(image.fill_word(original.len() - 1, 2, trap).is_err());
    }
}
