use bald_eh_frame::decode_pc_begin_in;
use bald_eh_frame_read::augmentation::parse_cie_fde_enc;

#[test]
fn signed_native_personality_uses_the_target_word() {
    for word in [4usize, 8] {
        // CIE v1, zPR, code/data alignment, return register, augmentation.
        let mut cie = vec![0; 8];
        cie.extend_from_slice(&[1, b'z', b'P', b'R', 0, 1, 0x78, 16]);
        cie.push((word + 2) as u8);
        cie.push(0x08);
        cie.extend(std::iter::repeat_n(0xff, word));
        cie.push(0x1b);
        let length = (cie.len() - 4) as u32;
        cie[..4].copy_from_slice(&length.to_le_bytes());
        assert_eq!(parse_cie_fde_enc(&cie, word).unwrap(), 0x1b);
        cie.truncate(cie.len() - 2);
        assert!(parse_cie_fde_enc(&cie, word).is_err());
    }
}

#[test]
fn signed_native_fde_offsets_are_sign_extended_in_both_byte_orders() {
    for word in [4usize, 8] {
        for big in [false, true] {
            let mut bytes = vec![0xff; word];
            bytes.extend(std::iter::repeat_n(0, word));
            let mask = if word == 4 { u32::MAX as u64 } else { u64::MAX };
            assert_eq!(
                decode_pc_begin_in(&bytes, 0x08, 0, word, big).unwrap(),
                (mask, true)
            );
            assert_eq!(
                decode_pc_begin_in(&bytes, 0x18, 16, word, big).unwrap(),
                (15, true)
            );
        }
    }
}

#[test]
fn conversion_metadata_keeps_fragment_layout_compact() {
    assert_eq!(std::mem::size_of::<bald_layout_script_types::FragKind>(), 8);
    assert_eq!(std::mem::size_of::<bald_layout_script_types::Frag>(), 32);
}
