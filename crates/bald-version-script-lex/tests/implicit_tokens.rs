use bald_version_script_lex::{
    implicit::valid_gnu_version_bytes, tokenize_bytes_for, tokenize_gnu_implicit,
};

#[test]
fn implicit_lexer_preserves_checked_token_boundaries_for_every_byte() {
    for (prefix, suffix) in [
        (b"V".as_slice(), b" {};".as_slice()),
        (b"V { global: ".as_slice(), b"plain; };".as_slice()),
        (b"V { global: pre".as_slice(), b"fix; };".as_slice()),
        (b"V { global: \"pre".as_slice(), b"fix\"; };".as_slice()),
        (b"V { global: [".as_slice(), b"]; };".as_slice()),
        (b"# ".as_slice(), b"\nV {};".as_slice()),
        (b"/* ".as_slice(), b" */ V {};".as_slice()),
        (b"V { global: foo:".as_slice(), b":bar; };".as_slice()),
    ] {
        for first in 0u8..=255 {
            for second in 0u8..=255 {
                let bytes = [prefix, &[first, second], suffix].concat();
                let ordinary = tokenize_bytes_for(&bytes, false);
                let checked = tokenize_gnu_implicit(&bytes);
                let valid = valid_gnu_version_bytes(&bytes) && ordinary.is_ok();
                assert_eq!(checked.is_ok(), valid, "{bytes:?}");
                if valid {
                    assert_eq!(checked, ordinary, "{bytes:?}");
                }
            }
        }
    }
}
