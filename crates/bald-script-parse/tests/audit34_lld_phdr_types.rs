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
    for kind in [
        "PT_OPENBSD_MUTABLE",
        "PT_OPENBSD_RANDOMIZE",
        "PT_OPENBSD_SYSCALLS",
        "PT_OPENBSD_WXNEEDED",
        "PT_OPENBSD_BOOTDATA",
    ] {
        if let Err(error) = parse_linking_for(&script(kind), None, false, true) {
            panic!("ld.lld accepts {kind}: {error}");
        }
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
