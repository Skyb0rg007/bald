use bald_eh_frame_read::{Entry, records_in, terminator_offset};
#[test]
fn length_scan_agrees_with_record_framing() {
    for big in [false, true] {
        for wide in [false, true] {
            for count in 0..20 {
                let mut bytes = Vec::new();
                for i in 0..count {
                    let size = 8u32 + i * 4;
                    if wide {
                        bytes.extend_from_slice(&[255; 4]);
                        bytes.extend_from_slice(&if big {
                            u64::from(size).to_be_bytes()
                        } else {
                            u64::from(size).to_le_bytes()
                        });
                    } else {
                        bytes.extend_from_slice(&if big {
                            size.to_be_bytes()
                        } else {
                            size.to_le_bytes()
                        });
                    }
                    bytes.resize(bytes.len() + size as usize, 0);
                }
                assert_eq!(terminator_offset(&bytes, big), None);
                let end = bytes.len();
                bytes.extend_from_slice(&[0; 12]);
                let expected = records_in(&bytes, big).find_map(|r| match r.unwrap() {
                    Entry::Terminator { offset } => Some(offset),
                    Entry::Record(_) => None,
                });
                assert_eq!(expected, Some(end));
                assert_eq!(terminator_offset(&bytes, big), expected);
            }
        }
    }
}
#[test]
fn malformed_frames_are_preserved() {
    for bytes in [
        &[1, 0, 0, 0][..],
        &[16, 0, 0, 0][..],
        &[255; 4][..],
        &[240, 255, 255, 255][..],
        &[0, 0][..],
    ] {
        assert_eq!(terminator_offset(bytes, false), None);
    }
}
