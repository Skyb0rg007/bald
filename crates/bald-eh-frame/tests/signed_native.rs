use bald_binary_read::endian::{ByteOrder, Le};
use bald_eh_frame::decode_pc_begin_in;
use bald_eh_frame_read::augmentation::{AugmentationScan, fde_encoding};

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
        Le::put_at::<u32>(&mut cie, 0, length);
        assert_eq!(fde_encoding(&cie, word, AugmentationScan::All).unwrap(), 0x1b);
        cie.truncate(cie.len() - 2);
        assert!(fde_encoding(&cie, word, AugmentationScan::All).is_err());
    }
}

#[test]
fn signed_native_fde_offsets_are_sign_extended_in_both_byte_orders() {
    for word in [4usize, 8] {
        for big in [false, true] {
            let mut bytes = vec![0xff; word];
            bytes.extend(std::iter::repeat_n(0, word));
            let mask = if word == 4 { u32::MAX as u64 } else { u64::MAX };
            assert_eq!(decode_pc_begin_in(&bytes, 0x08, 0, word, big).unwrap(), (mask, true));
            assert_eq!(decode_pc_begin_in(&bytes, 0x18, 16, word, big).unwrap(), (15, true));
        }
    }
}
