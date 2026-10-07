//! `demangleStringLiteral`: the `??_C@_` symbols of string literals.
//!
//! Ported from LLVM 23.1.1 (`llvmorg-23.1.1`):
//! `llvm/lib/Demangle/MicrosoftDemangle.cpp`. Part of the LLVM Project, under
//! the Apache License v2.0 with LLVM Exceptions; see
//! https://llvm.org/LICENSE.txt.
//! SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception

use bald_msvc_demangle_nodes::{CharKind, Data, NodeId};
use bald_msvc_demangle_state::State;

/// `demangleCharLiteral`; the input is not empty.
fn char_literal(st: &mut State<'_>) -> u8 {
    let Some(first) = st.pop_front() else {
        st.error = true;
        return 0;
    };
    if first != b'?' {
        return first;
    }
    let rebased = |c: u8| (b'A'..=b'P').contains(&c).then(|| c - b'A');
    match st.front() {
        Some(b'$') => {
            st.pos += 1;
            if let [high, low, ..] = *st.rest()
                && let (Some(high), Some(low)) = (rebased(high), rebased(low))
            {
                st.pos += 2;
                return (high << 4) | low;
            }
        }
        Some(c @ b'0'..=b'9') => {
            st.pos += 1;
            return b",/\\:. \n\t'-"[usize::from(c - b'0')];
        }
        Some(c @ b'a'..=b'z') => {
            st.pos += 1;
            return 0xE1 + (c - b'a');
        }
        Some(c @ b'A'..=b'Z') => {
            st.pos += 1;
            return 0xC1 + (c - b'A');
        }
        _ => {}
    }
    st.error = true;
    0
}

/// `demangleWcharLiteral`.
fn wchar_literal(st: &mut State<'_>) -> u32 {
    let high = char_literal(st);
    if st.error || st.is_empty() {
        st.error = true;
        return 0;
    }
    let low = char_literal(st);
    if st.error {
        return 0;
    }
    (u32::from(high) << 8) | u32::from(low)
}

/// `demangleStringLiteral`, after `?_C`.
pub fn string_literal(st: &mut State<'_>) -> Option<NodeId> {
    let mut out = Vec::new();
    let (char_kind, truncated) = decode(st, &mut out)?;
    let decoded = st.pool_text(&out);
    Some(st.push(Data::EncodedStringLiteral {
        decoded,
        truncated,
        char_kind,
    }))
}

fn decode(st: &mut State<'_>, out: &mut Vec<u8>) -> Option<(CharKind, bool)> {
    if !st.eat_str(b"@_") {
        return st.fail();
    }
    let wide = match st.pop_front() {
        Some(b'1') => true,
        Some(b'0') => false,
        _ => return st.fail(),
    };
    let (mut size, negative) = st.number();
    if st.error || negative || size < if wide { 2 } else { 1 } {
        return st.fail();
    }
    // The CRC, then `@`.
    let crc_end = st.rest().iter().position(|&c| c == b'@');
    let Some(crc_end) = crc_end else {
        return st.fail();
    };
    st.pos += crc_end + 1;
    if st.is_empty() {
        return st.fail();
    }
    if wide {
        let truncated = size > 64;
        while !st.eat(b'@') {
            if size % 2 != 0 || size == 0 || st.rest().len() < 2 {
                return st.fail();
            }
            let c = wchar_literal(st);
            if size != 2 || truncated {
                escaped_char(out, c);
            }
            size -= 2;
            if st.error {
                return st.fail();
            }
        }
        return Some((CharKind::Wchar, truncated));
    }
    // At most 32 bytes are encoded, but some compilers wrote more.
    let mut bytes = [0u8; 128];
    let mut decoded = 0;
    while !st.eat(b'@') {
        if st.is_empty() || decoded >= bytes.len() {
            return st.fail();
        }
        bytes[decoded] = char_literal(st);
        decoded += 1;
    }
    let bytes = &bytes[..decoded];
    let truncated = size > decoded as u64;
    let width = guess_char_byte_size(bytes, size);
    let kind = match width {
        1 => CharKind::Char,
        2 => CharKind::Char16,
        _ => CharKind::Char32,
    };
    let count = decoded / width;
    for (at, c) in bytes.chunks_exact(width).enumerate() {
        let c = c
            .iter()
            .rev()
            .fold(0u32, |value, &byte| (value << 8) | u32::from(byte));
        if at + 1 < count || truncated {
            escaped_char(out, c);
        }
    }
    Some((kind, truncated))
}

/// `guessCharByteSize`.
fn guess_char_byte_size(bytes: &[u8], size: u64) -> usize {
    if size % 2 == 1 {
        return 1;
    }
    let count = bytes.len();
    if size < 32 {
        let trailing = bytes.iter().rev().take_while(|&&b| b == 0).count();
        if trailing >= 4 && size.is_multiple_of(4) {
            return 4;
        }
        return if trailing >= 2 { 2 } else { 1 };
    }
    let nulls = bytes.iter().filter(|&&b| b == 0).count();
    if nulls >= 2 * count / 3 && size.is_multiple_of(4) {
        4
    } else if nulls >= count / 3 {
        2
    } else {
        1
    }
}

/// `outputEscapedChar`.
fn escaped_char(out: &mut Vec<u8>, c: u32) {
    let escape: &[u8] = match c {
        0 => b"\\0",
        0x27 => b"\\'",
        0x22 => b"\\\"",
        0x5C => b"\\\\",
        0x07 => b"\\a",
        0x08 => b"\\b",
        0x0C => b"\\f",
        0x0A => b"\\n",
        0x0D => b"\\r",
        0x09 => b"\\t",
        0x0B => b"\\v",
        0x20..=0x7E => {
            out.push(c as u8);
            return;
        }
        _ => {
            // `outputHex`: pairs of hex digits, most significant first.
            let mut digits = Vec::with_capacity(8);
            let mut c = c;
            while c != 0 {
                for _ in 0..2 {
                    digits.push(b"0123456789ABCDEF"[(c % 16) as usize]);
                    c /= 16;
                }
            }
            out.extend_from_slice(b"\\x");
            out.extend(digits.iter().rev());
            return;
        }
    };
    out.extend_from_slice(escape);
}
