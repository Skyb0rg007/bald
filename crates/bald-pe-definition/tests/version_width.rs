use bald_pe_definition::parse_module_definition;

#[test]
fn lld_version_accepts_unsigned_decimal_u32_before_narrowing() {
    for (version, expected) in [
        ("1.2", Some((1, 2))),
        ("65535.65535", Some((65535, 65535))),
        ("65536.2", Some((0, 2))),
        ("1.65536", Some((1, 0))),
        ("65537.65538", Some((1, 2))),
        ("4294967295.4294967295", Some((65535, 65535))),
        ("4294967296.2", None),
        ("010.020", Some((10, 20))),
        ("+1.2", None),
        ("1.+2", None),
        ("-1.2", None),
        ("0x1.2", None),
    ] {
        let text = format!("VERSION {version}\nEXPORTS\nfoo\n");
        let parsed = parse_module_definition("version.def", text.as_bytes(), false);
        assert_eq!(
            parsed.ok().and_then(|d| d.image_version),
            expected,
            "{version}"
        );
    }
}

#[test]
fn gnu_version_policy_remains_separate() {
    assert_eq!(
        parse_module_definition("gnu.def", b"VERSION +1.2", true)
            .unwrap()
            .image_version,
        Some((1, 2))
    );
}
