//! GNU's assumed-script mode turns otherwise ignored version bytes into errors.

// Bits identify token starts and continuations in tag/body lexer states.
pub(crate) const WORD: [u8; 256] = {
    let mut table = [0; 256];
    let mut at = 0;
    while at < 256 {
        let byte = at as u8;
        table[at] = if byte.is_ascii_alphabetic() || matches!(byte, b'.' | b'$' | b'_') {
            15
        } else if byte.is_ascii_digit() {
            12
        } else if matches!(byte, b'*' | b'?' | b'[' | b']' | b'-' | b'!' | b'^' | b'\\') {
            10
        } else {
            0
        };
        at += 1;
    }
    table
};

/// Whether GNU's version lexer can consume every byte without an invalid-byte
/// warning. An explicit script may ignore such bytes, while a positional script
/// is rejected as an unrecognized object format (binutils 2.44 ldlex.l).
/// This validates lexical boundaries only; the version parser owns grammar.
pub fn valid_gnu_version_bytes(bytes: &[u8]) -> bool {
    let mut at = 0;
    let mut depth = 0usize;
    while let Some(&byte) = bytes.get(at) {
        match byte {
            b' ' | b'\t' | b'\r' | b'\n' => at += 1,
            b'#' => {
                at += 1;
                while bytes.get(at).is_some_and(|&byte| byte != b'\n') {
                    at += 1;
                }
            }
            b'/' if bytes.get(at + 1) == Some(&b'*') => {
                at += 2;
                while at + 1 < bytes.len() && &bytes[at..at + 2] != b"*/" {
                    at += 1;
                }
                if at + 1 >= bytes.len() {
                    return false;
                }
                at += 2;
            }
            b'{' => {
                depth += 1;
                at += 1;
            }
            b'}' => {
                depth = depth.saturating_sub(1);
                at += 1;
            }
            b':' | b';' => at += 1,
            b'"' if depth != 0 => {
                at += 1;
                while bytes.get(at).is_some_and(|&byte| byte != b'"') {
                    at += 1;
                }
                if at == bytes.len() {
                    return false;
                }
                at += 1;
            }
            _ => {
                let (start, continuation) = if depth == 0 { (1, 4) } else { (2, 8) };
                if WORD[byte as usize] & start == 0 {
                    return false;
                }
                at += 1;
                while let Some(&byte) = bytes.get(at) {
                    if WORD[byte as usize] & continuation != 0 {
                        at += 1;
                    } else if depth != 0 && bytes[at..].starts_with(b"::") {
                        at += 2;
                    } else {
                        break;
                    }
                }
            }
        }
    }
    true
}
