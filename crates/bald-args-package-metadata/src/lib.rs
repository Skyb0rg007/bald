//! `--package-metadata`: the JSON a `.note.package` carries, validated
//! before it is written.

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
    check_package_metadata(text)?;
    if !lld && !text.trim_ascii_start().starts_with(['{', '[']) {
        diagnostics.warn(format_args!(
            "--package-metadata needs an object/array; ignoring"
        ));
        Ok(None)
    } else {
        Ok(Some(text.to_string()))
    }
}

fn json_whitespace(b: &[u8], at: &mut usize) {
    while b
        .get(*at)
        .is_some_and(|byte| matches!(byte, b' ' | b'\t' | b'\r' | b'\n'))
    {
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
            let (close, is_object) = if byte == b'{' {
                (b'}', true)
            } else {
                (b']', false)
            };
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
                                for _ in 0..4 {
                                    if !b.get(*at)?.is_ascii_hexdigit() {
                                        return None;
                                    }
                                    *at += 1;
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
            if byte == b'-' {
                *at += 1;
            }
            match *b.get(*at)? {
                b'0' => *at += 1,
                b'1'..=b'9' => json_digits(b, at)?,
                _ => return None,
            }
            if b.get(*at) == Some(&b'.') {
                *at += 1;
                json_digits(b, at)?;
            }
            if b.get(*at).is_some_and(|byte| matches!(byte, b'e' | b'E')) {
                *at += 1;
                if b.get(*at).is_some_and(|byte| matches!(byte, b'+' | b'-')) {
                    *at += 1;
                }
                json_digits(b, at)?;
            }
            Some(())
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
