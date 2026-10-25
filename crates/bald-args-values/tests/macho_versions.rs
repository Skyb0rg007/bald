use bald_args_values::{parse_deployment_version, parse_dylib_version};

#[test]
fn dylib_identity_skips_empty_components_without_losing_widths() {
    for (text, packed) in [
        ("0", 0),
        ("1.", 0x10000),
        (".2", 0x20000),
        ("..3", 0x30000),
        ("1..3", 0x10300),
        (".1..2...3.", 0x10203),
        ("1.2.3..", 0x10203),
        ("0001..0002", 0x10200),
        ("..65535", 0xffff0000),
        ("65535.255.255", u32::MAX),
    ] {
        assert_eq!(parse_dylib_version(text).unwrap(), packed, "{text}");
    }
    for text in [
        "",
        ".",
        "..",
        "...",
        "+1",
        "1.+2",
        "1.2.+3",
        "1.-2",
        " 1",
        "1 ",
        "1x",
        "１",
        "1.2.3.0",
        "65536",
        "1.256",
        "1.2.256",
        "4294967296",
    ] {
        assert!(parse_dylib_version(text).is_err(), "{text}");
    }
}

#[test]
fn deployment_versions_keep_explicit_component_boundaries() {
    for (text, packed) in [("0", 0), ("11", 0xb0000), ("011.002.003", 0xb0203)] {
        assert_eq!(parse_deployment_version(text).unwrap(), packed, "{text}");
    }
    for text in ["", ".", ".11", "11.", "11..2", "11.2.3.", "+11", "11.+2"] {
        assert!(parse_deployment_version(text).is_err(), "{text}");
    }
    // Keep the existing safety policy: never wrap an oversized packed field.
    for text in ["65536", "11.256", "11.2.256"] {
        assert!(parse_deployment_version(text).is_err(), "{text}");
    }
}
