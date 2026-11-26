//! Scalar values: LLVM's `ScalarNode::getValue` and its line folding.
use std::borrow::Cow;

/// The value of a raw plain or quoted scalar, and the offset (into `raw`) of
/// an unrecognized escape. LLVM yields the empty string after one.
pub(crate) fn scalar(raw: &str) -> (Cow<'_, str>, Option<usize>) {
    match raw.as_bytes()[0] {
        // LLVM strips one byte from each end without checking either is a
        // quote: an unterminated single-quoted scalar can reach here.
        b'"' => {
            let mut error = None;
            let value = fold(inner(raw), b"\\\r\n", |rest, out| {
                let at = raw.len() - 1 - rest.len();
                escape(rest, out).unwrap_or_else(|offset| {
                    error.get_or_insert(at + offset);
                    out.clear();
                    ""
                })
            });
            match error {
                Some(at) => (Cow::Borrowed(""), Some(at)),
                None => (value, None),
            }
        }
        b'\'' => (
            fold(inner(raw), b"'\r\n", |rest, out| {
                out.push('\'');
                rest.get(2..).unwrap_or("")
            }),
            None,
        ),
        _ => (fold(raw.trim_end_matches(['\r', '\n', ' ', '\t']), b"\r\n", |rest, _| rest), None),
    }
}

/// Without the first byte and the last character. LLVM strips a byte, but
/// its last character is only ever multi-byte when the scanner stopped inside
/// it, and the stream's `str` holds that whole character.
fn inner(raw: &str) -> &str {
    let end = raw.char_indices().next_back().map_or(0, |(at, _)| at);
    raw.get(1..end.max(1)).unwrap_or("")
}

/// LLVM's `parseScalarValue`: a line break and the blanks around it become one
/// space, and each further empty line a newline. `unescape` handles any
/// other byte of `special`, returning the text after its sequence.
fn fold<'a>(
    mut text: &'a str,
    special: &[u8],
    mut unescape: impl FnMut(&'a str, &mut String) -> &'a str,
) -> Cow<'a, str> {
    let find = |text: &str| match *special {
        [a, b] => memchr::memchr2(a, b, text.as_bytes()),
        [a, b, c] => memchr::memchr3(a, b, c, text.as_bytes()),
        _ => unreachable!("two or three special bytes"),
    };
    let Some(mut at) = find(text) else { return Cow::Borrowed(text) };
    let mut out = String::with_capacity(text.len());
    let mut last_break = None;
    loop {
        let byte = text.as_bytes()[at];
        if byte != b'\r' && byte != b'\n' {
            out.push_str(&text[..at]);
            text = unescape(&text[at..], &mut out);
            last_break = None;
        } else {
            match text[..at].rfind(|c| c != ' ' && c != '\t') {
                Some(content) => {
                    out.push_str(&text[..content + text[content..].chars().next().unwrap().len_utf8()]);
                    out.push(' ');
                    last_break = Some(' ');
                }
                None => match last_break {
                    Some(' ') => {
                        out.pop();
                        out.push('\n');
                        last_break = Some('\n');
                    }
                    Some(_) => out.push('\n'),
                    None => {
                        out.push(' ');
                        last_break = Some(' ');
                    }
                },
            }
            let skip = if text[at..].starts_with("\r\n") { 2 } else { 1 };
            text = text[at + skip..].trim_start_matches([' ', '\t']);
        }
        match find(text) {
            Some(next) => at = next,
            None => break,
        }
    }
    out.push_str(text);
    Cow::Owned(out)
}

/// One double-quoted escape at the start of `text`; Err holds the offset of
/// an unrecognized one.
fn escape<'a>(text: &'a str, out: &mut String) -> Result<&'a str, usize> {
    let Some(&code) = text.as_bytes().get(1) else { return Err(0) };
    if !code.is_ascii() {
        return Err(1);
    }
    let rest = &text[2..];
    let simple = match code {
        b'\r' | b'\n' => {
            let rest = if code == b'\r' { rest.strip_prefix('\n').unwrap_or(rest) } else { rest };
            return Ok(rest.trim_start_matches([' ', '\t']));
        }
        b'0' => '\0',
        b'a' => '\x07',
        b'b' => '\x08',
        b't' | b'\t' => '\t',
        b'n' => '\n',
        b'v' => '\x0B',
        b'f' => '\x0C',
        b'r' => '\r',
        b'e' => '\x1B',
        b' ' => ' ',
        b'"' => '"',
        b'/' => '/',
        b'\\' => '\\',
        b'N' => '\u{85}',
        b'_' => '\u{A0}',
        b'L' => '\u{2028}',
        b'P' => '\u{2029}',
        b'x' | b'u' | b'U' => {
            let digits = match code {
                b'x' => 2,
                b'u' => 4,
                _ => 8,
            };
            // Too short an escape is dropped with its letter, as in LLVM.
            if rest.len() < digits {
                return Ok(rest);
            }
            let hex = &rest.as_bytes()[..digits];
            let value = if hex.iter().all(u8::is_ascii_hexdigit) {
                hex.iter().fold(0, |value, &b| value << 4 | char::from(b).to_digit(16).unwrap())
            } else {
                0xFFFD
            };
            // LLVM skips bytes; a Rust string must resume on a character.
            let mut digits = digits;
            while !rest.is_char_boundary(digits) {
                digits += 1;
            }
            // LLVM would encode a surrogate as invalid UTF-8; a Rust string
            // holds the replacement character instead. It drops values past
            // U+10FFFF.
            match char::from_u32(value) {
                Some(c) => out.push(c),
                None if value <= 0x10FFFF => out.push('\u{FFFD}'),
                None => {}
            }
            return Ok(&rest[digits..]);
        }
        _ => return Err(1),
    };
    out.push(simple);
    Ok(rest)
}
