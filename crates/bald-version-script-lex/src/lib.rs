//! The tokenizer for GNU ld version scripts and dynamic lists.
#[derive(Debug, PartialEq)]
pub enum Tok {
    LBrace,
    RBrace,
    Semi,
    Colon,
    Word(String),
    /// A double-quoted symbol expression: GNU treats wildcard bytes inside it
    /// literally rather than passing them to fnmatch.
    Literal(String),
}
const SPECIAL: [bool; 256] = {
    let mut table = [false; 256];
    let bytes = b" \t\r\n\x0b\x0c{};#:/[";
    let mut i = 0;
    while i < bytes.len() {
        table[bytes[i] as usize] = true;
        i += 1;
    }
    table
};
pub fn tokenize(text: &str) -> Result<Vec<Tok>, &'static str> {
    tokenize_for(text, false)
}
pub fn tokenize_for(text: &str, lld: bool) -> Result<Vec<Tok>, &'static str> {
    let b = text.as_bytes();
    let mut toks = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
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
                i += 1;
            }
            b'}' => {
                toks.push(Tok::RBrace);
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
                let word = String::from_utf8_lossy(&b[start..i]).into_owned();
                if i < b.len() {
                    i += 1;
                }
                toks.push(Tok::Literal(word));
            }
            _ => {
                let start = i;
                let mut scan_classes = true;
                while i < b.len() {
                    if !SPECIAL[b[i] as usize] {
                        i += 1;
                        continue;
                    }
                    if b[i] == b'[' && scan_classes {
                        let len = if lld {
                            bald_llvm_glob::class_len(&b[i..]).ok().flatten()
                        } else {
                            bald_symbol_pattern::character_class_len(&b[i..])
                        };
                        if let Some(len) = len {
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
                toks.push(Tok::Word(
                    String::from_utf8_lossy(&b[start..i]).into_owned(),
                ));
            }
        }
    }
    Ok(toks)
}
