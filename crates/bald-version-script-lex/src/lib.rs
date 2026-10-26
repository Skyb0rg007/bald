//! The tokenizer for GNU ld version scripts and dynamic lists.
pub mod implicit;

use bstr::BString;
#[derive(Debug, PartialEq)]
pub enum Tok {
    LBrace,
    RBrace,
    Semi,
    Colon,
    Word(BString),
    /// A double-quoted symbol expression: GNU treats wildcard bytes inside it
    /// literally rather than passing them to fnmatch.
    Literal(BString),
}
const SPECIAL: [bool; 256] = {
    let mut table = [false; 256];
    let bytes = b" \t\r\n\x0b\x0c{};#:/[";
    let mut i = 0;
    while i < bytes.len() {
        table[bytes[i] as usize] = true;
        i += 1;
    }
    let mut high = 128;
    while high < 256 {
        table[high] = true;
        high += 1;
    }
    table
};
const TAG_SPECIAL: [bool; 256] = {
    let mut table = [true; 256];
    let mut i = 0;
    while i < 128 {
        let byte = i as u8;
        if byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.') {
            table[i] = false;
        }
        i += 1;
    }
    table
};
pub fn tokenize(text: &str) -> Result<Vec<Tok>, &'static str> {
    tokenize_for(text, false)
}
pub fn tokenize_for(text: &str, lld: bool) -> Result<Vec<Tok>, &'static str> {
    tokenize_bytes_for(text.as_bytes(), lld)
}
pub fn tokenize_bytes_for(b: &[u8], lld: bool) -> Result<Vec<Tok>, &'static str> {
    let mut toks = Vec::new();
    let mut i = 0;
    let mut depth = 0usize;
    let tag_byte = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'$');
    while i < b.len() {
        match b[i] {
            byte if !byte.is_ascii() => {
                if lld {
                    toks.push(Tok::Word(vec![byte].into()));
                }
                i += 1;
            }
            byte if !lld
                && depth == 0
                && !tag_byte(byte)
                && !matches!(byte, b'{' | b'}' | b';' | b'#')
                && !(byte == b'/' && b.get(i + 1) == Some(&b'*'))
                && !byte.is_ascii_whitespace() =>
            {
                i += 1;
            }
            b' ' | b'\t' | b'\r' | b'\n' | 0x0b | 0x0c => i += 1,
            b'#' => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                i += 2;
                while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                    i += 1;
                }
                if i + 1 >= b.len() {
                    return Err("unterminated comment in version script");
                }
                i += 2;
            }
            b'{' => {
                toks.push(Tok::LBrace);
                depth += 1;
                i += 1;
            }
            b'}' => {
                toks.push(Tok::RBrace);
                depth = depth.saturating_sub(1);
                i += 1;
            }
            b';' => {
                toks.push(Tok::Semi);
                i += 1;
            }
            b':' if b.get(i + 1) != Some(&b':') => {
                toks.push(Tok::Colon);
                i += 1;
            }
            b'"' => {
                i += 1;
                // Bytes, not chars: a UTF-8 name must keep its encoding.
                let start = i;
                while i < b.len() && b[i] != b'"' {
                    i += 1;
                }
                let word = BString::from(&b[start..i]);
                if i < b.len() {
                    i += 1;
                }
                toks.push(Tok::Literal(word));
            }
            _ => {
                let start = i;
                let tag = !lld && depth == 0;
                // V_TAG admits '$' only as its first character. Patterns
                // inside a node continue through the ordinary fast path.
                if tag {
                    i += 1;
                }
                let mut scan_classes = true;
                let special = if tag { &TAG_SPECIAL } else { &SPECIAL };
                while i < b.len() {
                    if !special[b[i] as usize] {
                        i += 1;
                        continue;
                    }
                    if !b[i].is_ascii() || (tag && (b[i] == b'$' || !tag_byte(b[i]))) {
                        break;
                    }
                    if b[i] == b'[' && scan_classes {
                        let len = if lld {
                            bald_llvm_glob::class_len(&b[i..]).ok().flatten()
                        } else {
                            bald_symbol_pattern::character_class_len(&b[i..])
                        };
                        if let Some(len) = len.filter(|&len| b[i..i + len].is_ascii()) {
                            i += len;
                            continue;
                        }
                        // No repeated scans of an unmatched bracket's suffix.
                        scan_classes = false;
                    }
                    if matches!(
                        b[i],
                        b' ' | b'\t' | b'\r' | b'\n' | 0x0b | 0x0c | b'{' | b'}' | b';' | b'#'
                    ) {
                        break;
                    }
                    if !lld && b[i..].starts_with(b"/*") {
                        break;
                    }
                    if b[i] == b':' {
                        // `global:` is grammar; `namespace::name` is one C++
                        // pattern token. Consume a double colon as content.
                        if b.get(i + 1) == Some(&b':') {
                            i += 2;
                            continue;
                        }
                        break;
                    }
                    i += 1;
                }
                toks.push(Tok::Word(BString::from(&b[start..i])));
            }
        }
    }
    Ok(toks)
}
