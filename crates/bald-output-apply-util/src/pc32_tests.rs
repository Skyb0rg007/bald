use super::pc32_value;

#[test]
fn wrapped_pc32_fields_match_independent_wide_arithmetic_at_signed_boundaries() {
    for (symbol, addend, place) in [
        (0, 0, 0),
        (0, i32::MIN as i64, 0),
        (0, i32::MAX as i64, 0),
        (0, i32::MIN as i64 - 1, 0),
        (0, i32::MAX as i64 + 1, 0),
        (i64::MAX, 1, i64::MIN),
        (i64::MIN, -1, i64::MAX),
        (i64::MAX, i64::MAX, -2),
        (i64::MIN, i64::MIN, 0),
        (0, 0, i64::MIN),
        (1 << 32, -4, 1 << 32),
        (0, -4, (1 << 31) - 4),
        (0, -4, 1 << 31),
        (1 << 48, 7, (1 << 48) + 10),
        (i64::MIN, 4, i64::MIN + 7),
    ] {
        let wide = i128::from(symbol) + i128::from(addend) - i128::from(place);
        let bits = wide.rem_euclid(1i128 << 64);
        let signed = if bits >= 1i128 << 63 {
            bits - (1i128 << 64)
        } else {
            bits
        };
        let expected = i32::try_from(signed).ok().map(|value| value as u32);
        assert_eq!(
            pc32_value(symbol, addend, place).ok(),
            expected,
            "symbol={symbol}, addend={addend}, place={place}"
        );
    }
}
