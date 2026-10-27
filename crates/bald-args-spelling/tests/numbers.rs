use bald_args_spelling::numbers::strtoul;

#[test]
fn strtoul_saturates_overflow_before_applying_a_sign() {
    for text in [
        "18446744073709551616",
        "-18446744073709551616",
        "-0x10000000000000000",
        "+18446744073709551616",
    ] {
        assert_eq!(strtoul(text), (Some(u64::MAX), ""));
    }
    assert_eq!(strtoul("-18446744073709551615"), (Some(1), ""));
    assert_eq!(strtoul("-1"), (Some(u64::MAX), ""));
    assert_eq!(strtoul(" 	+010tail"), (Some(8), "tail"));
}
