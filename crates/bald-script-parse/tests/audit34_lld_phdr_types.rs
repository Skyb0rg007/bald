//! Round-34 audit: the PHDRS type names LLD knows.

use bald_script_parse::parse_linking_for;

fn script(kind: &str) -> String {
    format!(
        "PHDRS {{ p {kind}; t PT_LOAD FILEHDR PHDRS; }} SECTIONS {{ . = SIZEOF_HEADERS; .text : {{ *(.text) }} :t }}"
    )
}

/// Severity: wrong-output (accepts-invalid / rejects valid, LLD personality).
/// Rule: LLD's `ScriptParser::readPhdrType` knows exactly PT_NULL, PT_LOAD,
/// PT_DYNAMIC, PT_INTERP, PT_NOTE, PT_SHLIB, PT_PHDR, PT_TLS,
/// PT_GNU_EH_FRAME, PT_GNU_STACK, PT_GNU_RELRO and the OpenBSD types
/// PT_OPENBSD_MUTABLE, PT_OPENBSD_RANDOMIZE, PT_OPENBSD_SYSCALLS,
/// PT_OPENBSD_WXNEEDED, PT_OPENBSD_BOOTDATA (ld.lld 18 and 23 link them);
/// any other name is "invalid program header type", including
/// PT_GNU_PROPERTY, which only GNU ld knows.
/// Repro: `PHDRS { p PT_OPENBSD_RANDOMIZE; ... }` links with ld.lld 23 and is
/// rejected by bald as ld.lld; `PHDRS { p PT_GNU_PROPERTY; ... }` is the
/// reverse. GNU-personality bald matches GNU ld 2.42 (the opposite table).
/// Offender: `bald-script-parse-policy/src/lib.rs` `phdr_type`, one GNU table
/// shared by both personalities.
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

/// Severity: wrong-output (same root cause as above: `phdr_type` is not
/// LLD's `readPhdrType`).
/// Rule: LLD reads a numeric segment type with its script `parseInt`
/// (`0x` hex, `h`/`H` hex suffix, `K`/`M` multipliers, decimal; no sign) and
/// truncates it to 32 bits. ld.lld 23 links `PHDRS { p 4h; }` (PT_NOTE),
/// `p 1K` (type 0x400) and `p 4294967297` (PT_LOAD), and rejects `p +4`.
/// Repro: bald as ld.lld rejects the first three ("unknown segment type")
/// and accepts `+4` (Rust's `from_str_radix` takes a leading `+`).
/// Offender: `bald-script-parse-policy/src/lib.rs` `phdr_type` numeric arm.
#[test]
fn lld_phdr_numeric_types_use_lld_integers() {
    for (kind, value) in [("4h", 4), ("4H", 4), ("1K", 1024), ("1M", 1048576), ("4294967297", 1)] {
        let parsed = parse_linking_for(&script(kind), None, false, true).unwrap();
        assert_eq!(parsed.sections.unwrap().phdrs()[0].p_type, value, "{kind}");
    }
    assert!(parse_linking_for(&script("+4"), None, false, true).is_err(), "ld.lld rejects +4");
}
