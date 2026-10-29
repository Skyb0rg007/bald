use bald_args_values::parse_remap_bytes_for;
use std::path::PathBuf;

#[test]
fn gnu_destinations_keep_equals_while_lld_rejects_extra_separators() {
    for destination in ["b=c.o", "=b", "b=", "b=c=d"] {
        let rule = format!("input={destination}");
        assert_eq!(
            parse_remap_bytes_for(rule.as_bytes(), false).unwrap(),
            (b"input".to_vec(), PathBuf::from(destination))
        );
        assert!(parse_remap_bytes_for(rule.as_bytes(), true).is_err());
    }
    for lld in [false, true] {
        for invalid in ["input", "input=", "input\\="] {
            assert!(parse_remap_bytes_for(invalid.as_bytes(), lld).is_err());
        }
    }
}

#[test]
fn reproducer_patterns_keep_literal_equals_and_backslash_parity() {
    for lld in [false, true] {
        for pattern in [r"a\=b", r"glob\[\*\?\]\=é", r"a\\\=b", r"a\\"] {
            let rule = format!("{pattern}=copy");
            assert_eq!(
                parse_remap_bytes_for(rule.as_bytes(), lld).unwrap(),
                (pattern.as_bytes().to_vec(), PathBuf::from("copy"))
            );
        }
    }
}

#[test]
#[cfg(unix)]
fn gnu_raw_non_utf8_destination_is_lossless() {
    use std::os::unix::ffi::OsStrExt;
    let (_, path) = parse_remap_bytes_for(b"input=raw=\xff", false).unwrap();
    assert_eq!(path.as_os_str().as_bytes(), b"raw=\xff");
}
