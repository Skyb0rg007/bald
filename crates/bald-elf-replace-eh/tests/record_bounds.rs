use bald_elf_replace_eh::parse;

#[test]
fn every_fixed_field_and_augmentation_stays_within_its_record() {
    // CIE: version1, zR, align1/-8, return16, one-byte pcrel sdata4 encoding.
    let mut cie = vec![0u8; 4];
    cie.extend_from_slice(&[0, 0, 0, 0, 1, b'z', b'R', 0, 1, 0x78, 16, 1, 0x1b]);
    let length = (cie.len() - 4) as u32;
    cie[..4].copy_from_slice(&length.to_le_bytes());
    for length in [1u32, 3, 4, 7, 8, 11, 12] {
        let mut data = cie.clone();
        data.extend_from_slice(&length.to_le_bytes());
        data.extend_from_slice(&((cie.len() + 4) as u32).to_le_bytes());
        data.resize(cie.len() + 32, 0);
        assert!(parse(&data).is_err(), "invalid FDE length {length}");
    }
    let mut data = cie.clone();
    data.extend_from_slice(&13u32.to_le_bytes());
    data.extend_from_slice(&((cie.len() + 4) as u32).to_le_bytes());
    data.extend_from_slice(&[0u8; 9]);
    assert_eq!(parse(&data).unwrap().fdes.len(), 1);
    *data.last_mut().unwrap() = 1; // Declared augmentation extends past this record.
    assert!(parse(&data).is_err());
}
