use bald_wasm_types::types::InputTypes;

#[test]
fn sections_match_the_frozen_encoder_including_remapping_and_overflow() {
    for bytes in [
        &[0][..],
        &[1, 0x60, 2, 0x7f, 0x7e, 1, 0x7f],
        &[1, 0x60, 0x80, 0, 0],    // Non-minimal parameter-count LEB is canonicalized.
        &[1, 0x4e, 1, 0x60, 0, 0], // Explicit singleton recursion group.
        &[2, 0x5f, 1, 0x7f, 0, 0x5e, 0x7e, 1],
        &[1, 0x50, 0, 0x5f, 0], // Non-final type without a parent.
        &[2, 0x50, 0, 0x5f, 0, 0x4f, 1, 0, 0x5f, 0],
        &[2, 0x60, 0, 0, 0x5f, 1, 0x63, 0, 0],
        &[2, 0x5f, 0, 0x5f, 1, 0x63, 1, 0], // Self-index overflows when shifted by MAX.
        &[1, 0x4e, 2, 0x5f, 1, 0x63, 1, 0, 0x5f, 1, 0x63, 0, 0],
    ] {
        let mut before = bald_test_support_wasm_types::old::InputTypes::default();
        let mut after = InputTypes::default();
        before.read(bytes).unwrap();
        after.read(bytes).unwrap();
        for base in [0, 17, 128, u32::MAX] {
            let expected = before.shifted_section(base);
            let actual = after.shifted_section(base);
            assert_eq!(actual.is_ok(), expected.is_ok(), "{bytes:02x?}, {base}");
            if let (Ok(actual), Ok(expected)) = (actual, expected) {
                assert_eq!(actual, expected, "{bytes:02x?}, {base}");
            }
        }
    }
}
