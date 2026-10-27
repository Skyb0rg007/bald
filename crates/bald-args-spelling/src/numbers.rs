/// C's `strtoul(text, &end, 0)`: leading space, a sign, then `0x` hex, `0`
/// octal or decimal digits, saturating; a negative value wraps. `None` and
/// all of `text` back when there are no digits, else the value and the rest.
pub fn strtoul(text: &str) -> (Option<u64>, &str) {
    let body = text.trim_start_matches([' ', '\t', '\n', '\r', '\x0b', '\x0c']);
    let (negative, body) = match body.as_bytes().first() {
        Some(b'-') => (true, &body[1..]),
        Some(b'+') => (false, &body[1..]),
        _ => (false, body),
    };
    let hex = (body.strip_prefix("0x").or_else(|| body.strip_prefix("0X")))
        .filter(|digits| digits.starts_with(|c: char| c.is_ascii_hexdigit()));
    let (radix, digits) = match hex {
        Some(digits) => (16, digits),
        None if body.starts_with('0') => (8, body),
        None => (10, body),
    };
    let len = digits
        .find(|c: char| !c.is_digit(radix))
        .unwrap_or(digits.len());
    if len == 0 {
        return (None, text);
    }
    let value = match u64::from_str_radix(&digits[..len], radix) {
        Ok(value) if negative => value.wrapping_neg(),
        Ok(value) => value,
        Err(_) => u64::MAX,
    };
    (Some(value), &digits[len..])
}

/// LLVM's unsigned decimal u32 version component, narrowed to a PE field.
pub fn decimal_version(text: &str) -> Option<u16> {
    if !text.starts_with(|c: char| c.is_ascii_digit()) {
        return None;
    }
    text.parse::<u32>().ok().map(|value| value as u16)
}
