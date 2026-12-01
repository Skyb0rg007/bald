//! Response text decoding and the cold native-byte tokenizer.
use anyhow::{Result, bail};

pub enum Content {
    Text(String, bool),
    Native(Vec<u8>),
}

pub fn decode(bytes: Vec<u8>, gnu: bool) -> Result<(String, bool)> {
    match read(bytes, gnu, false)? {
        Content::Text(text, truncated) => Ok((text, truncated)),
        Content::Native(bytes) => Ok((String::from_utf8(bytes)?, false)),
    }
}

/// One UTF-8 validation on ordinary files; retain invalid bytes only for the
/// native tokenizer. GNU's discarded suffix is read if it reveals PE quoting.
pub fn read(bytes: Vec<u8>, gnu: bool, infer_quoting: bool) -> Result<Content> {
    if bytes.starts_with(&[0xff, 0xfe]) || bytes.starts_with(&[0xfe, 0xff]) {
        if !bytes.len().is_multiple_of(2) {
            bail!("truncated UTF-16 response file");
        }
        let little = bytes[0] == 0xff;
        let words: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|b| if little { u16::from_le_bytes([b[0], b[1]]) } else { u16::from_be_bytes([b[0], b[1]]) })
            .collect();
        Ok(Content::Text(String::from_utf16(&words)?, false))
    } else {
        let (mut text, truncated) = match String::from_utf8(bytes) {
            Ok(text) => (text, false),
            Err(error)
                if gnu
                    && nul_len(error.as_bytes()) < error.utf8_error().valid_up_to()
                    && !(infer_quoting
                        && error.as_bytes().windows(5).any(|head| {
                            head.eq_ignore_ascii_case(b"/out:") || head.eq_ignore_ascii_case(b"-out:")
                        })) =>
            {
                let mut bytes = error.into_bytes();
                bytes.truncate(nul_len(&bytes));
                (String::from_utf8(bytes)?, true)
            }
            Err(error) => return Ok(Content::Native(error.into_bytes())),
        };
        if text.starts_with('\u{feff}') {
            text.drain(..3);
        }
        Ok(Content::Text(text, truncated))
    }
}

#[inline]
pub fn nul_len(bytes: &[u8]) -> usize {
    // SAFETY: memchr reads only the supplied slice, and its result is within it.
    let nul = unsafe { libc::memchr(bytes.as_ptr().cast(), 0, bytes.len()) };
    if nul.is_null() { bytes.len() } else { nul as usize - bytes.as_ptr() as usize }
}

#[inline]
pub fn windows_response_whitespace(byte: u8) -> bool {
    matches!(byte, 0 | b' ' | b'\t' | b'\r' | b'\n')
}

#[inline]
pub fn response_whitespace(byte: u8, gnu: bool) -> bool {
    // GNU/libiberty uses C `isspace`: horizontal/vertical tab, LF, FF, CR and
    // space. Rust's `is_ascii_whitespace` deliberately omits vertical tab.
    if gnu {
        byte == b' ' || byte.wrapping_sub(b'\t') <= b'\r' - b'\t'
    } else {
        matches!(byte, b' ' | b'\t' | b'\r' | b'\n')
    }
}

#[inline]
pub fn gnu_response_escapes(quote: Option<u8>, next: Option<u8>) -> bool {
    match quote {
        Some(b'\'') => false,
        Some(b'"') => matches!(next, None | Some(b'\\' | b'"' | b'$' | b'`' | b'\n')),
        _ => true,
    }
}

/// Native tokens use the same POSIX or Windows quotation rules as UTF-8
/// response files, then share the ordinary typed argv transport.
pub fn tokens(bytes: &[u8], windows: bool, gnu: bool) -> Result<Vec<String>> {
    let gnu = gnu && !windows;
    let bytes = if gnu { &bytes[..nul_len(bytes)] } else { bytes };
    let whitespace = |b: u8| {
        if windows { windows_response_whitespace(b) } else { response_whitespace(b, gnu) }
    };
    let mut tokens = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        while at < bytes.len() && whitespace(bytes[at]) {
            at += 1;
        }
        if at == bytes.len() {
            break;
        }
        let mut token = Vec::new();
        let mut quote = None;
        while at < bytes.len() && (quote.is_some() || !whitespace(bytes[at])) {
            let byte = bytes[at];
            if windows {
                let first = at;
                while at < bytes.len() && bytes[at] == b'\\' {
                    at += 1;
                }
                let slashes = at - first;
                if bytes.get(at) == Some(&b'"') {
                    token.extend(std::iter::repeat_n(b'\\', slashes / 2));
                    at += 1;
                    if slashes % 2 != 0 || quote.is_some() && bytes.get(at) == Some(&b'"') {
                        token.push(b'"');
                        if slashes % 2 == 0 {
                            at += 1;
                        }
                    } else {
                        quote = if quote.is_some() { None } else { Some(b'"') };
                    }
                } else {
                    token.extend_from_slice(&bytes[first..at]);
                    if at < bytes.len() && (quote.is_some() || !whitespace(bytes[at])) {
                        token.push(bytes[at]);
                        at += 1;
                    }
                }
            } else if byte == b'\\' && (!gnu || gnu_response_escapes(quote, bytes.get(at + 1).copied())) {
                at += 1;
                if at < bytes.len() {
                    if !gnu || bytes[at] != b'\n' {
                        token.push(bytes[at]);
                    }
                    at += 1;
                } else if !gnu {
                    token.push(b'\\');
                }
            } else if quote == Some(byte) {
                quote = None;
                at += 1;
            } else if quote.is_none() && matches!(byte, b'"' | b'\'') {
                quote = Some(byte);
                at += 1;
            } else {
                token.push(byte);
                at += 1;
            }
        }
        token.truncate(nul_len(&token));
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            tokens.push(std::ffi::OsString::from_vec(token));
        }
        #[cfg(not(unix))]
        {
            tokens.push(std::ffi::OsString::from(String::from_utf8(token)?));
        }
    }
    bald_native_argv::transport(tokens).map_err(anyhow::Error::msg)
}

#[cfg(all(test, unix))]
mod tests {
    use super::tokens;
    use bald_native_argv::Parse;
    use std::os::unix::ffi::OsStrExt;

    #[test]
    fn raw_quoted_paths_and_transport_lookalikes_keep_distinct_meanings() {
        for windows in [false, true] {
            let args = tokens(b"\"a \xff.o\" \"--bald-internal-native-file=ff\"", windows, false).unwrap();
            let mut argv: Vec<_> = args.iter().map(String::as_str).collect();
            let mut parse = Parse::prepare(&mut argv);
            assert_eq!(parse.file(argv[0]).unwrap().unwrap().as_os_str().as_bytes(), b"a \xff.o");
            assert_eq!(argv[1], "--bald-internal-native-file=ff");
            assert!(parse.file(argv[1]).unwrap().is_none());
            parse.finish().unwrap();
        }
    }

    #[test]
    fn native_tokens_follow_the_selected_whitespace_and_nul_rules() {
        let gnu = tokens(b"\"a\xff.o\"\x0bnext.o\0ignored\xff", false, true).unwrap();
        assert_eq!(&gnu[2..], ["next.o"]);
        let windows = tokens(b"\"a\xff.o\"\x0bnext.o", true, false).unwrap();
        let mut args: Vec<_> = windows.iter().map(String::as_str).collect();
        let mut parse = Parse::prepare(&mut args);
        assert_eq!(parse.file(args[0]).unwrap().unwrap().as_os_str().as_bytes(), b"a\xff.o\x0bnext.o");
    }
}
