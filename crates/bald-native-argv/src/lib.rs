//! Cold typed transport for native positional paths through UTF-8 argv snapshots.
//! Hex payloads are explicit input instructions, never surrogate filenames.
use std::ffi::OsString;
use std::path::PathBuf;

pub const HEADER: &str = "--bald-internal-native-argv-v1";
const FILE: &str = "--bald-internal-native-file=";
const LITERAL: &str = "--bald-internal-literal-file=";

fn marker(text: &str) -> Option<&str> {
    text.strip_prefix(FILE)
        .or_else(|| text.strip_prefix(LITERAL))
}
fn encode(prefix: &str, bytes: &[u8]) -> String {
    let mut text = String::with_capacity(prefix.len() + bytes.len() * 2);
    text.push_str(prefix);
    const HEX: &[u8] = b"0123456789abcdef";
    for &byte in bytes {
        text.push(HEX[(byte >> 4) as usize] as char);
        text.push(HEX[(byte & 15) as usize] as char);
    }
    text
}

/// Called only after whole-buffer UTF-8 validation failed. Ordinary invocations
/// keep their existing single buffer, spans and allocation count.
pub fn transport(arguments: Vec<OsString>) -> Result<Vec<String>, String> {
    let mut result = Vec::with_capacity(arguments.len() + 1);
    let mut literal = false;
    for argument in arguments {
        match argument.into_string() {
            Ok(text) => {
                if marker(&text).is_some() {
                    result.push(format!("{LITERAL}{text}"));
                } else {
                    literal |= text == "--";
                    result.push(text);
                }
            }
            Err(path) => {
                let bytes = path.as_encoded_bytes();
                if bytes.first() == Some(&b'@') || (!literal && bytes.first() == Some(&b'-')) {
                    return Err("non-UTF-8 option or response filename is unsupported".into());
                }
                result.push(encode(FILE, bytes));
            }
        }
    }
    // Keep the process dispatch prefixes where their existing readers expect
    // them. take_flavor removes its two words before the native args parser.
    let at = match result.first().map(String::as_str) {
        Some("-flavor") => result.len().min(2),
        Some("-run" | "--run") => 1,
        _ => 0,
    };
    result.insert(at, HEADER.to_owned());
    Ok(result)
}

/// Quote a transport-looking response token as its original UTF-8 text. The
/// parser restores it before option handling, without granting input capability.
pub fn escape_response(text: &str) -> Option<String> {
    marker(text).map(|_| format!("{LITERAL}{text}"))
}

/// Parser-local accounting proves each transported token was used as an input,
/// rather than swallowed as a UTF-8 output/symbol/library option operand.
#[derive(Default)]
pub struct Parse {
    active: bool,
    tokens: Vec<(usize, usize)>,
    consumed: usize,
}
impl Parse {
    pub fn prepare(arguments: &mut Vec<&str>) -> Self {
        if arguments.first().copied() != Some(HEADER) {
            return Self::default();
        }
        arguments.remove(0);
        let mut tokens = Vec::new();
        for text in arguments {
            if let Some(original) = text.strip_prefix(LITERAL) {
                *text = original;
            } else if text.starts_with(FILE) {
                tokens.push((text.as_ptr() as usize, text.len()));
            }
        }
        Self {
            active: true,
            tokens,
            consumed: 0,
        }
    }

    #[inline]
    pub fn active(&self) -> bool {
        self.active
    }
    pub fn file(&mut self, text: &str) -> Result<Option<PathBuf>, String> {
        if !self.active {
            return Ok(None);
        }
        if !self.tokens.contains(&(text.as_ptr() as usize, text.len())) {
            return Ok(None);
        }
        let payload = text
            .strip_prefix(FILE)
            .ok_or("invalid native input token")?;
        if payload.len() % 2 != 0 {
            return Err("malformed native input transport".into());
        }
        let mut bytes = Vec::with_capacity(payload.len() / 2);
        for pair in payload.as_bytes().as_chunks::<2>().0 {
            let digit = |byte: u8| (byte as char).to_digit(16).map(|digit| digit as u8);
            let (Some(a), Some(b)) = (digit(pair[0]), digit(pair[1])) else {
                return Err("malformed native input transport".into());
            };
            bytes.push(a * 16 + b);
        }
        if bytes.contains(&0) {
            return Err("NUL in native input path".into());
        }
        #[cfg(unix)]
        let path = {
            use std::os::unix::ffi::OsStringExt;
            PathBuf::from(OsString::from_vec(bytes))
        };
        #[cfg(not(unix))]
        let path = PathBuf::from(
            String::from_utf8(bytes)
                .map_err(|_| "native path is not representable on this host")?,
        );
        self.consumed += 1;
        Ok(Some(path))
    }
    pub fn finish(&self) -> Result<(), String> {
        if self.tokens.len() != self.consumed {
            return Err(
                "a non-UTF-8 argument was used as an option operand, rather than an input file"
                    .into(),
            );
        }
        Ok(())
    }
}
