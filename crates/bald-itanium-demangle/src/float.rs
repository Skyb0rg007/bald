//! Hexadecimal floating literals, without host libc or floating-point rounding.
use bald_itanium_demangle_ast::{Id, Kind, Tree};
pub(super) fn literal(tree: &Tree<'_>, ty: Id, value: Id) -> Option<String> {
    let node = tree.node(ty);
    if node.kind != Kind::Builtin {
        return None;
    }
    let (digits, frac_bits, exp_bits, bias, suffix, extended) = match node.num {
        3 => (16, 52, 11, 1023, "", false),
        4 => (20, 63, 15, 16383, "L", true),
        5 => (8, 23, 8, 127, "f", false),
        _ => return None,
    };
    let hex = tree.text(value);
    if hex.len() != digits {
        return None;
    }
    let bits = u128::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()?;
    let sign = if bits >> (frac_bits + exp_bits + u32::from(extended)) & 1 != 0 {
        "-"
    } else {
        ""
    };
    let exp = ((bits >> (frac_bits + u32::from(extended))) & ((1 << exp_bits) - 1)) as i32;
    let frac = bits & ((1u128 << frac_bits) - 1);
    if extended && exp != 0 && bits & (1 << 63) == 0 {
        return Some(format!("{sign}nanL"));
    }
    if exp == (1 << exp_bits) - 1 {
        return Some(format!(
            "{sign}{}{suffix}",
            if frac == 0 { "inf" } else { "nan" }
        ));
    }
    if exp == 0 && frac == 0 && (!extended || bits & (1 << 63) == 0) {
        return Some(format!("{sign}0x0p+0{suffix}"));
    }
    let mut exponent = exp.max(1) - bias;
    let mut mantissa = if extended {
        bits & ((1 << 64) - 1)
    } else {
        frac | (u128::from(exp != 0) << frac_bits)
    };
    let mut fraction_bits = frac_bits;
    // C promotes float to double for %a, which normalizes its subnormals too.
    if digits == 8 && exp == 0 {
        let top = 127 - mantissa.leading_zeros();
        exponent -= (frac_bits - top) as i32;
        fraction_bits = top;
    }
    if extended {
        fraction_bits -= 3;
        exponent -= 3;
    }
    let top = mantissa >> fraction_bits;
    mantissa &= (1u128 << fraction_bits) - 1;
    let nibbles = fraction_bits.div_ceil(4);
    let aligned = mantissa << (nibbles * 4 - fraction_bits);
    let fraction = format!("{aligned:0width$x}", width = nibbles as usize);
    let fraction = fraction.trim_end_matches('0');
    let dot = if fraction.is_empty() { "" } else { "." };
    Some(format!(
        "{sign}0x{top:x}{dot}{fraction}p{exponent:+}{suffix}"
    ))
}
