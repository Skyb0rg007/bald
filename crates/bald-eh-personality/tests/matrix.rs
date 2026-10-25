use bald_eh_personality::{absolute, fields};
#[test]
fn absolute_fields_follow_augmentation_order_version_and_endianness() {
    for big in [false, true] {
        for version in [1, 3] {
            for augmentation in [b"zPLR".as_slice(), b"zLPR", b"zRPL", b"zSGBP"] {
                for encoding in [0, 4] {
                    let mut body = vec![version];
                    body.extend_from_slice(augmentation);
                    body.push(0);
                    body.extend_from_slice(&[0x81, 1, 0xf8, 0x7e]); // multibyte ULEB/SLEB
                    if version == 1 {
                        body.push(65);
                    } else {
                        body.extend_from_slice(&[0x81, 1]);
                    }
                    let size_at = body.len();
                    body.push(0);
                    let mut pointer = 0;
                    for &code in &augmentation[1..] {
                        match code {
                            b'P' => {
                                body.push(encoding);
                                pointer = body.len();
                                body.extend_from_slice(&[0; 8]);
                            }
                            b'R' | b'L' => body.push(0x1b),
                            b'S' | b'B' | b'G' => {}
                            _ => unreachable!(),
                        }
                    }
                    body[size_at] = (body.len() - size_at - 1) as u8;
                    let len = (body.len() + 4) as u32;
                    let mut cie = if big {
                        len.to_be_bytes()
                    } else {
                        len.to_le_bytes()
                    }
                    .to_vec();
                    cie.extend_from_slice(&[0; 4]);
                    cie.extend_from_slice(&body);
                    assert_eq!(absolute(&cie), Some((pointer + 7, pointer + 8)));
                    let mut section = cie.clone();
                    section.extend_from_slice(&cie);
                    assert_eq!(
                        fields(&section, big),
                        [
                            (pointer + 8, pointer + 7),
                            (cie.len() + pointer + 8, cie.len() + pointer + 7)
                        ]
                    );
                    cie[pointer + 7] = 0x9c;
                    assert_eq!(absolute(&cie), None);
                }
            }
        }
    }
}
