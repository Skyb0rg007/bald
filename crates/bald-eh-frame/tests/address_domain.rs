use bald_eh_frame::decode_pc_begin_in;

#[test]
fn encoded_addresses_obey_target_width_before_index_ordering() {
    for big in [false, true] {
        for word in [4, 8] {
            for enc in [0x02u8, 0x03, 0x04, 0x0a, 0x0b, 0x0c] {
                let width = match enc & 7 {
                    2 => 2,
                    3 => 4,
                    _ => 8,
                };
                for bits in [
                    0u64,
                    1,
                    0x7fff,
                    0x8000,
                    0xffff,
                    0x7fff_ffff,
                    0x8000_0000,
                    0xffff_ffff,
                    u64::MAX,
                ] {
                    let mask = u64::MAX >> (64 - width * 8);
                    let value = bits & mask;
                    let signed = enc & 8 != 0;
                    let raw = if signed {
                        ((value << (64 - width * 8)) as i64 >> (64 - width * 8)) as u64
                    } else {
                        value
                    };
                    let encoded = if big {
                        value.to_be_bytes()[8 - width..].to_vec()
                    } else {
                        value.to_le_bytes()[..width].to_vec()
                    };
                    for field in [0u64, 0x7fff_fff0, 0xffff_fff0, u64::MAX - 8] {
                        for relative in [false, true] {
                            let expected = if relative {
                                raw.wrapping_add(field)
                            } else {
                                raw
                            };
                            let expected = if word == 4 {
                                expected & 0xffff_ffff
                            } else {
                                expected
                            };
                            for empty in [false, true] {
                                let mut bytes = encoded.clone();
                                bytes.extend(std::iter::repeat_n(u8::from(!empty), width));
                                assert_eq!(
                                    decode_pc_begin_in(
                                        &bytes,
                                        enc | if relative { 0x10 } else { 0 },
                                        field,
                                        word,
                                        big
                                    )
                                    .unwrap(),
                                    (expected, empty)
                                );
                            }
                            for end in 0..width {
                                assert!(
                                    decode_pc_begin_in(&encoded[..end], enc, field, word, big)
                                        .is_err()
                                );
                            }
                        }
                    }
                }
            }
        }
    }
}
