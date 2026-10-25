use bald_script_number::scan_for;
#[test]
fn lld_suffix_multiplication_wraps_after_checked_initial_digits() {
    for suffix in ['K', 'k', 'M', 'm'] {
        let shift = if suffix.eq_ignore_ascii_case(&'k') {
            10
        } else {
            20
        };
        for value in [(u64::MAX >> shift), (u64::MAX >> shift) + 1, u64::MAX] {
            let text = format!("{value}{suffix}");
            assert_eq!(
                scan_for(text.as_bytes(), true).unwrap(),
                Some((value << shift, text.len()))
            );
            assert_eq!(
                scan_for(text.as_bytes(), false).unwrap(),
                Some((value << shift, text.len()))
            );
        }
        assert!(scan_for(format!("18446744073709551616{suffix}").as_bytes(), true).is_err());
    }
    assert_eq!(
        scan_for(b"18446744073709551615", true).unwrap(),
        Some((u64::MAX, 20))
    );
    assert!(scan_for(b"18446744073709551616", true).is_err());
}
