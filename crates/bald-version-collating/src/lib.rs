//! GNU's C-locale single-byte collating/equivalence elements. LLD retains
//! its independent bracket policy. Normalize once, before building filters.
use bald_version_script_lex::Tok;
use bstr::ByteSlice;
#[inline]
pub fn needed(text: &str) -> bool {
    needed_bytes(text.as_bytes())
}
pub fn needed_bytes(bytes: &[u8]) -> bool {
    memchr::memchr_iter(b'[', bytes).any(|at| matches!(bytes.get(at + 1), Some(b'.' | b'=')))
}
pub fn normalize(tokens: &mut [Tok]) {
    for token in tokens {
        let Tok::Word(word) = token else { continue };
        if word.find(b"[.").is_none() && word.find(b"[=").is_none() {
            continue;
        }
        let bytes = word.as_slice();
        let mut output = Vec::with_capacity(bytes.len());
        let mut i = 0;
        let mut class = false;
        while i < bytes.len() {
            if class
                && bytes.get(i) == Some(&b'[')
                && matches!(bytes.get(i + 1), Some(b'.' | b'='))
                && bytes.get(i + 3) == bytes.get(i + 1)
                && bytes.get(i + 4) == Some(&b']')
            {
                // Escape bracket/range metacharacters in the resulting class.
                let byte = bytes[i + 2];
                if matches!(byte, b'\\' | b']' | b'-' | b'!' | b'^' | b'[') {
                    output.push(b'\\');
                }
                output.push(byte);
                i += 5;
            } else {
                let byte = bytes[i];
                if byte == b'\\' && i + 1 < bytes.len() {
                    output.extend_from_slice(&bytes[i..i + 2]);
                    i += 2;
                    continue;
                }
                if byte == b'[' {
                    class = true;
                }
                if byte == b']' {
                    class = false;
                }
                output.push(byte);
                i += 1;
            }
        }
        *word = output.into();
    }
}
