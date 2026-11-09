//! Frontend-specific package-note validation without allocating a JSON tree.

use anyhow::{Result, bail};

/// Fail unless `text` is one JSON value with at most 256 recursive descents.
pub fn check_package_metadata(text: &str) -> Result<()> {
    let bytes = text.as_bytes();
    let mut at = 0usize;
    if json_value(bytes, &mut at, 0).is_none() || {
        json_whitespace(bytes, &mut at);
        at != bytes.len()
    } {
        bail!("--package-metadata is not valid JSON: {text}");
    }
    Ok(())
}

/// Validate one option value and apply the selected frontend's scalar policy.
pub fn parse_package_metadata(
    text: &str,
    lld: bool,
    diagnostics: &bald_args_diagnostics::Diagnostics,
) -> Result<Option<String>> {
    if lld {
        percent_bytes(text, |_| {})?;
        // LLD writes the note only for a non-empty last value.
        return Ok((!text.is_empty()).then(|| text.to_string()));
    }
    let decoded;
    let text = if text.as_bytes().contains(&b'%') {
        let mut bytes = Vec::with_capacity(text.len());
        gnu_percent_bytes(text, |byte| bytes.push(byte));
        if let Some(end) = bytes.iter().position(|byte| *byte == 0) {
            bytes.truncate(end);
        }
        let Ok(value) = String::from_utf8(bytes) else {
            diagnostics.warn(format_args!("--package-metadata is not valid UTF-8; ignoring"));
            return Ok(None);
        };
        decoded = value;
        decoded.as_str()
    } else {
        text
    };
    if check_package_metadata(text).is_err() {
        diagnostics.warn(format_args!("--package-metadata is not valid JSON; ignoring"));
        return Ok(None);
    }
    if !text.trim_ascii_start().starts_with(['{', '[']) {
        diagnostics.warn(format_args!("--package-metadata needs an object/array; ignoring"));
        Ok(None)
    } else {
        Ok(Some(text.to_string()))
    }
}

fn json_whitespace(b: &[u8], at: &mut usize) {
    while b.get(*at).is_some_and(|byte| matches!(byte, b' ' | b'\t' | b'\r' | b'\n')) {
        *at += 1;
    }
}

/// One JSON value at `at`, advancing past it. `None` on anything malformed.
fn json_value(b: &[u8], at: &mut usize, depth: u32) -> Option<()> {
    // Keep recursion explicitly bounded while accepting ordinary nested package
    // documents, including the reference-accepted 65/100-level fixtures. No
    // container allocation is needed, and shallower inputs take the same path.
    if depth > 256 {
        return None;
    }
    json_whitespace(b, at);
    let byte = *b.get(*at)?;
    match byte {
        b'{' | b'[' => {
            let (close, is_object) = if byte == b'{' { (b'}', true) } else { (b']', false) };
            *at += 1;
            json_whitespace(b, at);
            if *b.get(*at)? == close {
                *at += 1;
                return Some(());
            }
            loop {
                if is_object {
                    if *b.get(*at)? != b'"' {
                        return None;
                    }
                    json_value(b, at, depth + 1)?;
                    json_whitespace(b, at);
                    if *b.get(*at)? != b':' {
                        return None;
                    }
                    *at += 1;
                }
                json_value(b, at, depth + 1)?;
                json_whitespace(b, at);
                match *b.get(*at)? {
                    b',' => {
                        *at += 1;
                        json_whitespace(b, at);
                    }
                    c if c == close => {
                        *at += 1;
                        return Some(());
                    }
                    _ => return None,
                }
            }
        }
        b'"' => {
            *at += 1;
            loop {
                match *b.get(*at)? {
                    b'"' => {
                        *at += 1;
                        return Some(());
                    }
                    b'\\' => {
                        *at += 1;
                        match *b.get(*at)? {
                            b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => *at += 1,
                            b'u' => {
                                *at += 1;
                                let scalar = unicode_escape(b, at)?;
                                match scalar {
                                    0 | 0xdc00..=0xdfff => return None,
                                    0xd800..=0xdbff => {
                                        if b.get(*at..*at + 2)? != b"\\u" {
                                            return None;
                                        }
                                        *at += 2;
                                        if !(0xdc00..=0xdfff).contains(&unicode_escape(b, at)?) {
                                            return None;
                                        }
                                    }
                                    _ => {}
                                }
                            }
                            _ => return None,
                        }
                    }
                    0..=0x1f => return None,
                    _ => *at += 1,
                }
            }
        }
        b't' | b'f' | b'n' => {
            for word in [&b"true"[..], b"false", b"null"] {
                if b[*at..].starts_with(word) {
                    *at += word.len();
                    return Some(());
                }
            }
            None
        }
        b'-' | b'0'..=b'9' => {
            let start = *at;
            let mut real = false;
            if byte == b'-' {
                *at += 1;
            }
            match *b.get(*at)? {
                b'0' => *at += 1,
                b'1'..=b'9' => json_digits(b, at)?,
                _ => return None,
            }
            if b.get(*at) == Some(&b'.') {
                real = true;
                *at += 1;
                json_digits(b, at)?;
            }
            if b.get(*at).is_some_and(|byte| matches!(byte, b'e' | b'E')) {
                real = true;
                *at += 1;
                if b.get(*at).is_some_and(|byte| matches!(byte, b'+' | b'-')) {
                    *at += 1;
                }
                json_digits(b, at)?;
            }
            let number = std::str::from_utf8(&b[start..*at]).ok()?;
            if real {
                number.parse::<f64>().ok()?.is_finite().then_some(())
            } else {
                number.parse::<i64>().ok().map(|_| ())
            }
        }
        _ => None,
    }
}

/// Consume one or more decimal digits without imposing a numeric range.
fn json_digits(b: &[u8], at: &mut usize) -> Option<()> {
    let start = *at;
    while b.get(*at).is_some_and(u8::is_ascii_digit) {
        *at += 1;
    }
    (*at != start).then_some(())
}

fn unicode_escape(b: &[u8], at: &mut usize) -> Option<u16> {
    let mut value = 0;
    for _ in 0..4 {
        let digit = (*b.get(*at)? as char).to_digit(16)?;
        value = value * 16 + digit as u16;
        *at += 1;
    }
    Some(value)
}

/// Decode LLD's percent escapes into byte-preserving FDO note contents.
pub fn descriptor(text: &str, lld: bool) -> Result<Vec<u8>> {
    if !lld {
        return Ok(text.as_bytes().to_vec());
    }
    let mut bytes = Vec::with_capacity(text.len());
    percent_bytes(text, |byte| bytes.push(byte))?;
    Ok(bytes)
}
fn percent_bytes(text: &str, mut emit: impl FnMut(u8)) -> Result<()> {
    let bytes = text.as_bytes();
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        if byte == b'%' {
            let digit = |offset| bytes.get(offset).and_then(|byte| (*byte as char).to_digit(16));
            let Some(value) = digit(at + 1).zip(digit(at + 2)).map(|(hi, lo)| (hi * 16 + lo) as u8) else {
                bail!("--package-metadata: invalid percent escape at byte {at}");
            };
            emit(value);
            at += 3;
        } else {
            emit(byte);
            at += 1;
        }
    }
    Ok(())
}

fn gnu_percent_bytes(text: &str, mut emit: impl FnMut(u8)) {
    let bytes = text.as_bytes();
    let mut at = 0;
    while at < bytes.len() {
        let mut byte = bytes[at];
        if byte == b'%' {
            let hex = |index| bytes.get(index).and_then(|byte| (*byte as char).to_digit(16));
            if let Some((hi, lo)) = hex(at + 1).zip(hex(at + 2)) {
                byte = (hi * 16 + lo) as u8;
                at += 2;
            } else {
                for (name, decoded) in [
                    (b"%[comma]".as_slice(), b','),
                    (b"%[lbrace]", b'{'),
                    (b"%[rbrace]", b'}'),
                    (b"%[quot]", b'"'),
                    (b"%[space]", b' '),
                ] {
                    if bytes[at..].starts_with(name) {
                        byte = decoded;
                        at += name.len() - 1;
                        break;
                    }
                }
            }
        }
        emit(byte);
        at += 1;
    }
}
