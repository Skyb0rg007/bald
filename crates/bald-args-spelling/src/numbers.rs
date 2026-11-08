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
    let len = digits.find(|c: char| !c.is_digit(radix)).unwrap_or(digits.len());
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

/// LLVM StringRef::getAsInteger: no whitespace or plus sign; base zero
/// recognizes LLVM's radix prefixes, while base ten is decimal only.
pub fn llvm_unsigned(text: &str, radix: u32) -> Option<u64> {
    let (radix, digits) = if radix == 0 { crate::auto_radix_digits(text) } else { (radix, text) };
    if !digits.starts_with(|c: char| c.is_digit(radix)) {
        return None;
    }
    u64::from_str_radix(digits, radix).ok()
}

/// The signed LLVM reader accepts a minus sign, including i64::MIN.
pub fn llvm_signed(text: &str, radix: u32) -> Option<i64> {
    if let Some(digits) = text.strip_prefix('-') {
        let magnitude = llvm_unsigned(digits, radix)?;
        if magnitude == 1u64 << 63 { Some(i64::MIN) } else { i64::try_from(magnitude).ok().map(|n| -n) }
    } else {
        llvm_unsigned(text, radix).and_then(|n| i64::try_from(n).ok())
    }
}

/// GNU's exact pre-C23 unsigned reader, used by options that check endptr.
pub fn gnu_unsigned(text: &str) -> Option<u64> {
    match strtoul(text) {
        // strtoul converts an empty string to 0 with nothing left over.
        (value, "") => Some(value.unwrap_or(0)),
        _ => None,
    }
}
