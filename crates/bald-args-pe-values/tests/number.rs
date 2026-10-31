use bald_args_pe_values::{number, size_pair};

#[test]
fn numbers_sense_their_radix_as_lld_link_does() {
    for (text, value) in [
        ("010000000", 0x20_0000),
        ("0x10000000", 0x1000_0000),
        ("0b100000000000000", 0x4000),
        ("0o100000", 0x8000),
        ("010", 8),
        ("10", 10),
        ("0", 0),
    ] {
        assert_eq!(number(text).unwrap(), value, "{text}");
    }
    for bad in ["", "0x", "09", "+1", "-1", "0x1g", "1k"] {
        assert!(number(bad).is_err(), "{bad}");
    }
    assert_eq!(size_pair("0x800,0x2000").unwrap(), (0x800, Some(0x2000)));
}

#[test]
fn gnu_numeric_prefixes_keep_reserve_validation() {
    use bald_args_pe_values::mingw::{address, alignment, size_pair, version_component};
    for tail in [" ", ",", "junk", ".1"] {
        assert_eq!(
            address(&format!("0x10000000{tail}"), false).unwrap(),
            0x10000000
        );
        assert_eq!(
            version_component(&format!("7{tail}"), "version", false).unwrap(),
            7
        );
        assert_eq!(
            alignment(&format!("0x2000{tail}"), "alignment", false).unwrap(),
            0x2000
        );
    }
    assert_eq!(
        size_pair("0x200000,0x2000junk", "stack", false).unwrap(),
        (0x200000, Some(0x2000))
    );
    assert!(size_pair("0x200000junk,0x2000", "stack", false).is_err());
    assert_eq!(
        size_pair("0x200000,0x2000,ignored", "stack", false).unwrap(),
        (0x200000, Some(0x2000))
    );
}
