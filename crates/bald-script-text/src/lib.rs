//! Decode script text without imposing an encoding on ignored comments.
use std::string::FromUtf8Error;

/// Ordinary UTF-8 keeps its existing allocation and decoding path. On an
/// encoding error only, mask non-ASCII comment bytes and retry. Token bytes,
/// comment delimiters, line breaks and byte offsets are never changed.
#[inline]
pub fn decode(bytes: Vec<u8>) -> Result<String, FromUtf8Error> {
    match String::from_utf8(bytes) {
        Ok(text) => Ok(text),
        Err(error) => decode_comments(error.into_bytes()),
    }
}

#[cold]
fn decode_comments(mut bytes: Vec<u8>) -> Result<String, FromUtf8Error> {
    let mut i = 0;
    while i < bytes.len() {
        let boundary = i == 0
            || bytes[i - 1].is_ascii_whitespace()
            || matches!(bytes[i - 1], b'{' | b'}' | b';' | b':' | b'"');
        match bytes[i] {
            b'"' => {
                i += 1;
                while i < bytes.len() && bytes[i] != b'"' {
                    i += 1;
                }
                i += usize::from(i < bytes.len());
            }
            b'#' if boundary => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    if !bytes[i].is_ascii() {
                        bytes[i] = b' ';
                    }
                    i += 1;
                }
            }
            b'/' if boundary && bytes.get(i + 1) == Some(&b'*') => {
                i += 2;
                while i < bytes.len() && !bytes[i..].starts_with(b"*/") {
                    if !bytes[i].is_ascii() {
                        bytes[i] = b' ';
                    }
                    i += 1;
                }
                i += 2 * usize::from(i < bytes.len());
            }
            _ => i += 1,
        }
    }
    String::from_utf8(bytes)
}

/// A script/config filename retains POSIX bytes. Hosts without byte paths
/// reject unrepresentable names instead of selecting a replacement-character
/// filename.
pub fn native_path(bytes: &[u8]) -> Result<std::path::PathBuf, String> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        Ok(std::path::PathBuf::from(std::ffi::OsStr::from_bytes(bytes)))
    }
    #[cfg(not(unix))]
    {
        std::str::from_utf8(bytes)
            .map(std::path::PathBuf::from)
            .map_err(|error| format!("filename is not representable on this host: {error}"))
    }
}
