use bald_eh_frame_rewrite::{cie, fde};

#[test]
fn rewritten_cie_and_fde_preserve_explicit_numeric_formats() {
    for word in [4, 8] {
        for big in [false, true] {
            for (input, expected, width, signed) in [
                (0, if word == 8 { 0x1c } else { 0x1b }, word, true),
                (2, 0x12, 2, false),
                (3, 0x13, 4, false),
                (4, 0x14, 8, false),
                (8, 0x18, word, true),
                (10, 0x1a, 2, true),
                (11, 0x1b, 4, true),
                (12, 0x1c, 8, true),
            ] {
                let mut body = vec![0; 4];
                body.extend_from_slice(&[1, b'z', b'R', 0, 1, 0x78, 16, 1, input]);
                while !(body.len() + 4).is_multiple_of(4) {
                    body.push(0);
                }
                let size = body.len() as u32;
                let mut record = if big {
                    size.to_be_bytes()
                } else {
                    size.to_le_bytes()
                }
                .to_vec();
                record.extend(body);
                let plan = cie(&record, word, big).unwrap().unwrap();
                assert_eq!(plan.encoding, expected);
                assert_eq!(plan.record.signed, signed);
                assert_eq!(plan.width, width);
                let bytes = vec![0; 9 + 2 * width];
                let rewritten = fde(&bytes, &plan, big).unwrap();
                assert_eq!(rewritten.signed, signed);
                assert_eq!(rewritten.width, width);
            }
        }
    }
}
