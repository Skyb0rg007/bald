#[test]
fn scanner_respects_slice_bounds_alignment_and_termination() {
    for padding in 0..32 {
        for length in [0, 1, 7, 15, 16, 31, 32, 63, 64, 255, 1024] {
            let mut bytes = vec![0xff; padding + length + 2];
            bytes[padding + length] = 0;
            let data = &bytes[padding..padding + length + 1];
            assert_eq!(bald_input_name::find_nul(data), Some(length));
            assert_eq!(bald_input_name::find_nul(&data[..length]), None);
        }
    }
    for data in [&b"\0a\0\0longer string\0\xff\0"[..], &b"unterminated"[..]] {
        for start in 0..=data.len() {
            assert_eq!(
                bald_input_name::find_nul(&data[start..]),
                data[start..].iter().position(|&b| b == 0)
            );
        }
    }
}
