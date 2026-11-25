//! The PHDRS type names LLD knows.

use bald_script_parse::parse_linking_for;

fn script(kind: &str) -> String {
    format!(
        "PHDRS {{ p {kind}; t PT_LOAD FILEHDR PHDRS; }} SECTIONS {{ . = SIZEOF_HEADERS; .text : {{ *(.text) }} :t }}"
    )
}

/// LLD's `readPhdrType` knows PT_NULL..PT_TLS, PT_GNU_EH_FRAME,
/// PT_GNU_STACK, PT_GNU_RELRO and the PT_OPENBSD_* types; anything else,
/// including GNU-only PT_GNU_PROPERTY, is "invalid program header type".
#[test]
fn lld_phdr_type_names_follow_lld() {
    for (kind, value) in [
        ("PT_OPENBSD_MUTABLE", 0x65a3_dbe5),
        ("PT_OPENBSD_RANDOMIZE", 0x65a3_dbe6),
        ("PT_OPENBSD_SYSCALLS", 0x65a3_dbe7),
        ("PT_OPENBSD_WXNEEDED", 0x65a3_dbe8),
        ("PT_OPENBSD_BOOTDATA", 0x65a4_1be6),
    ] {
        let parsed = parse_linking_for(&script(kind), None, false, true).unwrap();
        assert_eq!(parsed.sections.unwrap().phdrs()[0].p_type, value, "{kind}");
        assert!(parse_linking_for(&script(kind), None, false, false).is_err(), "GNU ld rejects {kind}");
    }
    assert!(
        parse_linking_for(&script("PT_GNU_PROPERTY"), None, false, true).is_err(),
        "ld.lld rejects PT_GNU_PROPERTY"
    );
    assert!(
        parse_linking_for(&script("PT_GNU_PROPERTY"), None, false, false).is_ok(),
        "GNU ld accepts PT_GNU_PROPERTY"
    );
}

/// LLD reads a numeric segment type with its script `parseInt` (`0x`, `h`
/// suffix, `K`/`M`, decimal; no sign) and truncates it to 32 bits.
#[test]
fn lld_phdr_numeric_types_use_lld_integers() {
    for (kind, value) in [("4h", 4), ("4H", 4), ("1K", 1024), ("1M", 1048576), ("4294967297", 1)] {
        let parsed = parse_linking_for(&script(kind), None, false, true).unwrap();
        assert_eq!(parsed.sections.unwrap().phdrs()[0].p_type, value, "{kind}");
    }
    assert!(parse_linking_for(&script("+4"), None, false, true).is_err(), "ld.lld rejects +4");
}
