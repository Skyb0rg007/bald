use bald_eh_frame::decode_pc_begin_in;

#[test]
fn unsigned_pc_relative_pc_begin_wraps_on_32_bit_targets() {
    let back = (-0x8000i32 as u32).to_le_bytes();
    for enc in [0x10, 0x13] {
        let (pc, _) = decode_pc_begin_in(&back, enc, 0x1_0000, 4, false).unwrap();
        assert_eq!(pc, 0x8000, "{enc:#x}");
    }
}

#[test]
fn target_width_and_byte_order_do_not_change_pc_relative_coordinates() {
    for big in [false, true] {
        for word in [4, 8] {
            for base in [0, 0x10000, 0x7fff_ffff, 0xffff_fff0] {
                for delta in [0u32, 1, 0x7fff_ffff, 0x8000_0000, 0xffff_ffff] {
                    for signed in [false, true] {
                        let mut bytes = if big {
                            delta.to_be_bytes()
                        } else {
                            delta.to_le_bytes()
                        }
                        .to_vec();
                        bytes.extend_from_slice(&[0; 4]);
                        let displacement = if signed {
                            i64::from(delta as i32)
                        } else {
                            i64::from(delta)
                        };
                        let expected = (base as u64).wrapping_add_signed(displacement);
                        let expected = if word == 4 {
                            expected & 0xffff_ffff
                        } else {
                            expected
                        };
                        let encoding = if signed { 0x1b } else { 0x13 };
                        let (pc, empty) =
                            decode_pc_begin_in(&bytes, encoding, base, word, big).unwrap();
                        assert_eq!(
                            pc, expected,
                            "big={big} word={word} base={base:x} delta={delta:x}"
                        );
                        assert!(empty);
                        bytes[7] = 1;
                        assert!(
                            !decode_pc_begin_in(&bytes, encoding, base, word, big)
                                .unwrap()
                                .1
                        );
                        for length in 0..4 {
                            assert!(
                                decode_pc_begin_in(&bytes[..length], encoding, base, word, big)
                                    .is_err()
                            );
                        }
                    }
                }
            }
        }
    }
}
