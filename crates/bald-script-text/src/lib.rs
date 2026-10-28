//! Decode script text without imposing an encoding on ignored comments.
use std::string::FromUtf8Error;
pub mod replay;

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

/// The filename after a linker script's explicit sysroot prefix. Splitting
/// native encoded bytes at ASCII syntax preserves the host's path encoding.
pub fn sysroot_tail(input: &std::path::Path) -> Option<&std::path::Path> {
    let bytes = input.as_os_str().as_encoded_bytes();
    let mut tail = bytes
        .strip_prefix(b"=")
        .or_else(|| bytes.strip_prefix(b"${SYSROOT}"))
        .or_else(|| bytes.strip_prefix(b"$SYSROOT"))?;
    while tail.starts_with(b"/") {
        tail = &tail[1..];
    }
    // SAFETY: the slice comes from as_encoded_bytes and is split only at
    // ASCII boundaries, which cannot split a native multibyte encoding.
    let name = unsafe { std::ffi::OsStr::from_encoded_bytes_unchecked(tail) };
    Some(std::path::Path::new(name))
}

/// A script's directory spelling without normalizing interior `.` components.
/// The reference linkers retain those bytes in opened INPUT filenames.
pub fn script_parent(script: &std::path::Path) -> &std::path::Path {
    let bytes = script.as_os_str().as_encoded_bytes();
    let parent = bytes
        .iter()
        .rposition(|&byte| byte == b'/' || cfg!(windows) && byte == b'\\')
        .map_or(&bytes[..0], |at| {
            let end = at
                + usize::from(
                    at == 0 || cfg!(windows) && bytes.get(at.wrapping_sub(1)) == Some(&b':'),
                );
            &bytes[..end]
        });
    // SAFETY: as_encoded_bytes is split only at an ASCII directory separator.
    let parent = unsafe { std::ffi::OsStr::from_encoded_bytes_unchecked(parent) };
    std::path::Path::new(parent)
}

/// Preserve the sysroot's logical namespace until the filesystem open. Absolute
/// names in a script physically inside that root inherit it, including symlinks.
pub fn sysroot_input_path(
    root: Option<&std::path::Path>,
    chroot: Option<&std::path::Path>,
    script: &std::path::Path,
    input: &std::path::Path,
) -> std::path::PathBuf {
    use std::path::Path;
    if let Some(tail) = sysroot_tail(input) {
        return root.unwrap_or(Path::new("/")).join(tail);
    }
    if input.is_absolute()
        && let Some(root) = root
    {
        let inside = bald_chroot::resolve(chroot, script)
            .canonicalize()
            .ok()
            .zip(bald_chroot::resolve(chroot, root).canonicalize().ok())
            .is_some_and(|(script, root)| script.starts_with(root));
        if inside {
            return root.join(input.strip_prefix("/").unwrap_or(input));
        }
    }
    input.to_path_buf()
}
