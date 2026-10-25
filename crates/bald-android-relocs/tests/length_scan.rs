use bald_android_relocs::encoded_len;
use bald_binary_write::write_sleb128;

// Decode in i128, checking signed-i64 range independently of word boundary scans.
fn signed(bytes: &[u8], cursor: &mut usize) -> Result<i64, &'static str> {
    let mut value = 0i128;
    for shift in (0..70).step_by(7) {
        let byte = *bytes
            .get(*cursor)
            .ok_or("truncated APS2 relocation table")?;
        *cursor += 1;
        value |= i128::from(byte & 127) << shift;
        if byte & 128 == 0 {
            if byte & 64 != 0 {
                value -= 1i128 << (shift + 7);
            }
            return i64::try_from(value).map_err(|_| "overflowing APS2 integer");
        }
    }
    Err("overflowing APS2 integer")
}

fn reference(bytes: &[u8], rela: bool) -> Result<usize, &'static str> {
    if !bytes.starts_with(b"APS2") {
        return Err("missing APS2 header");
    }
    let mut cursor = 4;
    let count = signed(bytes, &mut cursor)?;
    signed(bytes, &mut cursor)?;
    if signed(bytes, &mut cursor)? != count {
        return Err("invalid APS2 group size");
    }
    if signed(bytes, &mut cursor)? != if rela { 8 } else { 0 } {
        return Err("invalid APS2 flags");
    }
    if count < 0 || count as usize > bytes.len() {
        return Err("invalid APS2 relocation count");
    }
    for _ in 0..count {
        signed(bytes, &mut cursor)?;
        signed(bytes, &mut cursor)?;
        if rela {
            signed(bytes, &mut cursor)?;
        }
    }
    Ok(cursor)
}

fn compare(bytes: &[u8], rela: bool) {
    assert_eq!(
        encoded_len(bytes, rela).map_err(|e| e.to_string()),
        reference(bytes, rela).map_err(str::to_owned),
        "rela={rela} bytes={bytes:?}"
    );
}

#[test]
fn integer_widths_truncations_padding_and_alignments_match_wide_decoder() {
    for rela in [false, true] {
        for value in [
            0,
            -1,
            63,
            -64,
            64,
            -65,
            8192,
            1 << 28,
            1 << 49,
            1 << 56,
            i64::MIN,
            i64::MAX,
        ] {
            let mut frame = b"APS2".to_vec();
            for n in [1, 0, 1, if rela { 8 } else { 0 }, value, value] {
                write_sleb128(&mut frame, n);
            }
            if rela {
                write_sleb128(&mut frame, value);
            }
            for end in 0..=frame.len() {
                compare(&frame[..end], rela);
            }
            for alignment in 0..8 {
                let mut padded = vec![0xa5; alignment];
                padded.extend(&frame);
                padded.extend([0; 32]);
                compare(&padded[alignment..], rela);
            }
        }
        for width in 1..=10 {
            for terminal in [0u8, 0x7f] {
                let mut frame = b"APS2".to_vec();
                for n in [1, 0, 1, if rela { 8 } else { 0 }] {
                    write_sleb128(&mut frame, n);
                }
                frame.extend(std::iter::repeat_n(terminal | 0x80, width - 1));
                frame.push(terminal); // Redundant sign-extension bytes stay valid.
                frame.extend([0; 32]);
                compare(&frame, rela);
            }
        }
        for tenth in 0..=255 {
            let mut frame = b"APS2".to_vec();
            for n in [1, 0, 1, if rela { 8 } else { 0 }] {
                write_sleb128(&mut frame, n);
            }
            frame.extend([0x80; 9]);
            frame.push(tenth);
            frame.extend([0; 32]);
            compare(&frame, rela);
        }
    }
}

#[test]
fn malformed_headers_and_payloads_match_wide_decoder() {
    let mut state = 0x123456789abcdef0u64;
    for rela in [false, true] {
        for length in 0..64 {
            for _ in 0..100 {
                let mut frame = b"APS2".to_vec();
                for n in [1, 0, 1, if rela { 8 } else { 0 }] {
                    write_sleb128(&mut frame, n);
                }
                frame.extend((0..length).map(|_| {
                    state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                    (state >> 32) as u8
                }));
                compare(&frame, rela);
                // Also exercise random noncanonical or malformed header integers.
                if length != 0 {
                    frame[4] = frame[8];
                }
                compare(&frame, rela);
            }
        }
    }
}

#[test]
fn batched_boundaries_match_decoder_with_partial_words_and_long_integers() {
    let values = [
        0,
        63,
        -64,
        64,
        -65,
        8192,
        1 << 28,
        1 << 49,
        1 << 56,
        i64::MIN,
        i64::MAX,
    ];
    for rela in [false, true] {
        for count in [3, 4, 8, 9, 17, 32] {
            for rotation in 0..values.len() {
                let mut frame = b"APS2".to_vec();
                for n in [count, 0, count, if rela { 8 } else { 0 }] {
                    write_sleb128(&mut frame, n);
                }
                for field in 0..count as usize * if rela { 3 } else { 2 } {
                    write_sleb128(&mut frame, values[(field + rotation) % values.len()]);
                }
                for end in 0..=frame.len() {
                    compare(&frame[..end], rela);
                }
                frame.extend([0; 32]);
                compare(&frame, rela);
            }
        }
    }
}

#[test]
fn batched_overflow_and_sign_checks_match_decoder_at_every_word_alignment() {
    for rela in [false, true] {
        for prefix in 0..16 {
            for width in 9..=12 {
                for terminal in 0..=255 {
                    let mut frame = b"APS2".to_vec();
                    for n in [32, 0, 32, if rela { 8 } else { 0 }] {
                        write_sleb128(&mut frame, n);
                    }
                    frame.extend(std::iter::repeat_n(0, prefix));
                    frame.extend(std::iter::repeat_n(0x80, width - 1));
                    frame.push(terminal);
                    frame.extend([0; 128]);
                    compare(&frame, rela);
                }
            }
        }
    }
}
