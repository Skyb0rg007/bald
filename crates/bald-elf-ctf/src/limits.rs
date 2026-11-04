use anyhow::{Context, Result, ensure};
use bald_ctf_types::Limits;

const KEYS: [&str; 5] = [
    "BALD_CTF_MAX_BYTES",
    "BALD_CTF_MAX_STRINGS",
    "BALD_CTF_MAX_TYPES",
    "BALD_CTF_MAX_REFERENCES",
    "BALD_CTF_MAX_DICTIONARIES",
];

fn value(index: usize, text: Option<&str>) -> Result<usize> {
    let name = KEYS[index];
    let text = text.with_context(|| format!("{name} must be a positive integer"))?;
    let number = text.parse().with_context(|| format!("{name} must be a positive integer that fits usize"))?;
    ensure!(number != 0, "{name} must be a positive integer");
    Ok(number)
}

fn finish(values: [usize; 5]) -> Result<Limits> {
    let [max_bytes, max_strings, max_types, max_references, max_dictionaries] = values;
    ensure!(max_types < 0x8000_0000, "BALD_CTF_MAX_TYPES exceeds the CTF type ID range");
    Ok(Limits { max_bytes, max_strings, max_types, max_references, max_dictionaries })
}

fn defaults() -> [usize; 5] {
    let limits = Limits::default();
    [limits.max_bytes, limits.max_strings, limits.max_types, limits.max_references, limits.max_dictionaries]
}

#[cfg(target_os = "linux")]
pub(super) fn read() -> Result<Limits> {
    unsafe extern "C" {
        static environ: *const *const std::ffi::c_char;
    }
    // SAFETY: production Bald never mutates its process environment; subprocess
    // settings use Command::env. The C environment remains immutable throughout
    // the link, including worker execution, so these borrowed pointers cannot be
    // invalidated. As with concurrent C getenv, foreign code must not mutate it.
    unsafe { entries(environ) }
}

#[cfg(not(target_os = "linux"))]
pub(super) fn read() -> Result<Limits> {
    let mut values = defaults();
    for (index, name) in KEYS.iter().enumerate() {
        if let Some(text) = std::env::var_os(name) {
            values[index] = value(index, text.to_str())?;
        }
    }
    finish(values)
}

#[cfg(target_os = "linux")]
unsafe fn matches(pointer: *const std::ffi::c_char, text: &[u8]) -> bool {
    for (offset, &byte) in text.iter().enumerate() {
        // SAFETY: the caller provides a NUL-terminated C string. A terminator
        // differs from every nonzero key byte, so iteration stops before it.
        if unsafe { *pointer.add(offset).cast::<u8>() } != byte {
            return false;
        }
    }
    true
}

#[cfg(target_os = "linux")]
unsafe fn entries(mut environment: *const *const std::ffi::c_char) -> Result<Limits> {
    let mut values = defaults();
    let mut seen = 0u8;
    if !environment.is_null() {
        loop {
            // SAFETY: the caller supplies an immutable NUL-terminated pointer
            // array whose nonnull elements are NUL-terminated C strings.
            let entry = unsafe { *environment };
            if entry.is_null() {
                break;
            }
            let prefix = b"BALD_CTF_MAX_";
            if unsafe { matches(entry, prefix) } {
                for (index, key) in KEYS.iter().enumerate() {
                    if seen & (1 << index) == 0
                        && unsafe { matches(entry.add(prefix.len()), &key.as_bytes()[prefix.len()..]) }
                        && unsafe { *entry.add(key.len()).cast::<u8>() } == b'='
                    {
                        let text = unsafe { std::ffi::CStr::from_ptr(entry.add(key.len() + 1)) };
                        values[index] = value(index, text.to_str().ok())?;
                        seen |= 1 << index;
                        break;
                    }
                }
            }
            // SAFETY: this nonnull entry precedes the array's null terminator.
            environment = unsafe { environment.add(1) };
        }
    }
    finish(values)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    fn read(raw: &[&[u8]]) -> anyhow::Result<bald_ctf_types::Limits> {
        let strings: Vec<_> = raw.iter().map(|bytes| std::ffi::CString::new(*bytes).unwrap()).collect();
        let mut pointers: Vec<_> = strings.iter().map(|text| text.as_ptr()).collect();
        pointers.push(std::ptr::null());
        // SAFETY: strings and the terminated pointer array remain alive and
        // immutable for the complete call. The real environment is untouched.
        unsafe { super::entries(pointers.as_ptr()) }
    }
    #[test]
    fn missing_unknown_and_duplicate_keys_match_getenv() {
        assert_eq!(read(&[]).unwrap().max_types, bald_ctf_types::Limits::default().max_types);
        let limits = read(&[
            b"B",
            b"BALD_CTF_MAX_",
            b"BALD_CTF_MAX_TYPES_EXTRA=garbage",
            b"BALD_CTF_MAX_OTHER=\xff",
            b"BALD_CTF_MAX_TYPES=+17",
            b"BALD_CTF_MAX_TYPES=bad",
            b"BALD_CTF_MAX_BYTES=19",
            b"BALD_CTF_MAX_STRINGS=23",
            b"BALD_CTF_MAX_REFERENCES=29",
            b"BALD_CTF_MAX_DICTIONARIES=31",
        ])
        .unwrap();
        assert_eq!(
            [limits.max_types, limits.max_bytes, limits.max_strings, limits.max_references, limits.max_dictionaries],
            [17, 19, 23, 29, 31]
        );
        assert!(read(&[b"BALD_CTF_MAX_TYPES=bad", b"BALD_CTF_MAX_TYPES=17"]).is_err());
    }
    #[test]
    fn malformed_non_utf8_zero_overflow_and_id_limits_are_rejected() {
        for text in ["", "0", "-1", " 1", "1 ", "184467440737095516160", "2147483648"] {
            let entry = format!("BALD_CTF_MAX_TYPES={text}");
            assert!(read(&[entry.as_bytes()]).is_err(), "{text}");
        }
        assert!(read(&[b"BALD_CTF_MAX_BYTES=\xff"]).is_err());
        assert_eq!(read(&[b"BALD_CTF_MAX_TYPES=2147483647"]).unwrap().max_types, 0x7fff_ffff);
    }
}
