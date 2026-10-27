//! Rare native filename identities inside otherwise UTF-8 diagnostic records.
//! NUL cannot occur in an OS filename, so a NUL-prefixed hex spelling cannot
//! collide with a real UTF-8 filename (including U+FFFD and literal escapes).
use std::borrow::Cow;
use std::path::{Path, PathBuf};

pub fn encode(bytes: &[u8]) -> Cow<'_, str> {
    if let Ok(text) = std::str::from_utf8(bytes)
        && bytes.first() != Some(&0)
    {
        return text.into();
    }
    let mut text = String::with_capacity(1 + bytes.len() * 2);
    text.push('\0');
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for byte in bytes {
        text.push(HEX[(byte >> 4) as usize] as char);
        text.push(HEX[(byte & 15) as usize] as char);
    }
    text.into()
}

pub fn decode(name: &str) -> Cow<'_, [u8]> {
    let Some(hex) = name.as_bytes().strip_prefix(&[0]) else {
        return name.as_bytes().into();
    };
    let digit = |byte: u8| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    };
    if hex.len() % 2 != 0 {
        return name.as_bytes().into();
    }
    let mut bytes = Vec::with_capacity(hex.len() / 2);
    for pair in hex.as_chunks::<2>().0 {
        let (Some(high), Some(low)) = (digit(pair[0]), digit(pair[1])) else {
            return name.as_bytes().into();
        };
        bytes.push(high * 16 + low);
    }
    bytes.into()
}

pub fn path(name: &str) -> Cow<'_, Path> {
    if !name.starts_with('\0') {
        return Path::new(name).into();
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        PathBuf::from(std::ffi::OsString::from_vec(decode(name).into_owned())).into()
    }
    // Unsupported native encodings fail normal filesystem validation, never
    // alias a lossy replacement filename. Unix byte paths are qualified here.
    #[cfg(not(unix))]
    {
        PathBuf::from(name).into()
    }
}

/// The retained spelling of an opened or probed path: UTF-8 borrows unchanged.
pub fn of_path(path: &Path) -> Cow<'_, str> {
    encode(path.as_os_str().as_encoded_bytes())
}

/// Split a linker search variable at its ASCII separator without converting
/// native directory names through Unicode. Empty entries retain cwd semantics.
pub fn split_paths(value: &std::ffi::OsStr, separator: u8) -> Vec<PathBuf> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        value
            .as_bytes()
            .split(|&byte| byte == separator)
            .map(|entry| PathBuf::from(std::ffi::OsStr::from_bytes(entry)))
            .collect()
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::{OsStrExt, OsStringExt};
        let wide: Vec<_> = value.encode_wide().collect();
        wide.split(|&unit| unit == u16::from(separator))
            .map(|entry| PathBuf::from(std::ffi::OsString::from_wide(entry)))
            .collect()
    }
    #[cfg(not(any(unix, windows)))]
    {
        value
            .to_str()
            .expect("unsupported native path encoding")
            .split(char::from(separator))
            .map(PathBuf::from)
            .collect()
    }
}

/// Whether a retained negative probe still holds. A native name this platform
/// cannot reopen losslessly fails closed rather than probing a lossy alias.
pub fn absent(name: &str) -> bool {
    (cfg!(unix) || !name.starts_with('\0')) && !path(name).exists()
}

/// Diagnostic text with each embedded native name restored to the bytes
/// GNU ld and LLD print. Text without NUL, every ordinary message, borrows.
pub fn restore(text: &[u8]) -> Cow<'_, [u8]> {
    if !text.contains(&0) {
        return text.into();
    }
    let mut out = Vec::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.iter().position(|&byte| byte == 0) {
        out.extend_from_slice(&rest[..at]);
        let hex = &rest[at + 1..];
        let digits = hex
            .iter()
            .take_while(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
            .count()
            & !1;
        if digits == 0 {
            out.push(0);
        }
        let name = std::str::from_utf8(&rest[at..at + 1 + digits]).expect("ASCII hex");
        out.extend_from_slice(&decode(name)[..digits / 2]);
        rest = &hex[digits..];
    }
    out.extend_from_slice(rest);
    out.into()
}

pub fn compare(a: &str, b: &str) -> std::cmp::Ordering {
    if a.starts_with('\0') || b.starts_with('\0') {
        decode(a).cmp(&decode(b))
    } else {
        a.cmp(b)
    }
}

#[cfg(test)]
mod tests {
    use super::{decode, encode};
    #[test]
    fn invalid_native_names_never_alias_unicode_or_display_escapes() {
        for bytes in [
            b"x\xff.o".as_slice(),
            b"x\xc3.o",
            b"x\xef\xbf\xbd.o",
            br"x\xff.o",
            b"\0ff",
        ] {
            assert_eq!(decode(&encode(bytes)).as_ref(), bytes);
        }
        assert_ne!(encode(b"x\xff.o"), encode(b"x\xef\xbf\xbd.o"));
    }

    #[test]
    fn diagnostics_restore_embedded_native_names_and_keep_decoys() {
        let raw = encode(b"a\xff.o");
        let text = format!("defined in {raw}\n>>> defined in a\u{fffd}.o\nlib.a({raw}):x");
        assert_eq!(
            &*super::restore(text.as_bytes()),
            b"defined in a\xff.o\n>>> defined in a\xef\xbf\xbd.o\nlib.a(a\xff.o):x"
        );
        let plain = b"plain message";
        assert!(matches!(
            super::restore(plain),
            std::borrow::Cow::Borrowed(_)
        ));
        assert_eq!(&*super::restore(b"nul\0z"), b"nul\0z");
    }

    #[cfg(unix)]
    #[test]
    fn retained_probes_reopen_native_bytes_not_their_lossy_alias() {
        use std::os::unix::ffi::OsStrExt;
        let dir = std::env::temp_dir().join(format!("bald-file-name-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let raw = dir.join(std::ffi::OsStr::from_bytes(b"x\xff.o"));
        let decoy = dir.join("x\u{fffd}.o");
        let name = super::of_path(&raw).into_owned();
        assert!(super::absent(&name));
        std::fs::write(&decoy, []).unwrap();
        assert!(super::absent(&name));
        std::fs::write(&raw, []).unwrap();
        assert!(!super::absent(&name));
        assert!(!super::absent(&super::of_path(&decoy)));
        assert!(matches!(
            super::of_path(&decoy),
            std::borrow::Cow::Borrowed(_)
        ));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
