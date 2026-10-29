use bald_args_values::parse_remap_bytes_for;
use std::path::PathBuf;

#[test]
fn dialects_keep_replacement_equals_and_escaped_pattern_equals_distinct() {
    assert_eq!(
        parse_remap_bytes_for(b"logical.o=chosen=a.o", false).unwrap(),
        (b"logical.o".to_vec(), PathBuf::from("chosen=a.o"))
    );
    assert!(parse_remap_bytes_for(b"logical.o=chosen=a.o", true).is_err());
    for lld in [false, true] {
        assert_eq!(
            parse_remap_bytes_for(br"glob\[\*\?\]\=asset.bin=stored", lld).unwrap(),
            (
                br"glob\[\*\?\]\=asset.bin".to_vec(),
                PathBuf::from("stored")
            )
        );
        assert_eq!(
            parse_remap_bytes_for(br"trailing\\=stored", lld).unwrap(),
            (br"trailing\\".to_vec(), PathBuf::from("stored"))
        );
        for invalid in [b"no-delimiter".as_slice(), b"empty=", br"only\=escaped"] {
            assert!(parse_remap_bytes_for(invalid, lld).is_err());
        }
    }
}
