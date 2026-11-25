//! Output-section `(TYPE = ...)` values.

use bald_script_parse::parse_linking_for;

fn script(kind: &str) -> String {
    format!("SECTIONS {{ .text : {{ *(.text) }} .X (TYPE = {kind}) : {{ BYTE(1) }} }}")
}

/// GNU ld knows SHT_PROGBITS, SHT_NOTE, SHT_NOBITS, SHT_INIT_ARRAY,
/// SHT_FINI_ARRAY, SHT_PREINIT_ARRAY and SHT_STRTAB; ld.lld the same minus
/// SHT_STRTAB. Other `SHT_` names are errors in both; any other value is an
/// expression truncated to 32 bits.
#[test]
fn output_section_type_values_follow_the_reference_tables() {
    for lld in [false, true] {
        for kind in [
            "SHT_NULL",
            "SHT_SYMTAB",
            "SHT_RELA",
            "SHT_HASH",
            "SHT_DYNAMIC",
            "SHT_REL",
            "SHT_DYNSYM",
            "SHT_GROUP",
            "SHT_RELR",
        ] {
            assert!(parse_linking_for(&script(kind), None, false, lld).is_err(), "lld={lld}: {kind} must be rejected");
        }
        for kind in [
            "SHT_PROGBITS",
            "SHT_NOTE",
            "SHT_NOBITS",
            "SHT_INIT_ARRAY",
            "SHT_FINI_ARRAY",
            "SHT_PREINIT_ARRAY",
            "-1",
            "0x100000001",
        ] {
            if let Err(error) = parse_linking_for(&script(kind), None, false, lld) {
                panic!("lld={lld}: {kind} must be accepted: {error}");
            }
        }
        for (kind, want) in [("-1", u32::MAX), ("0x100000001", 1)] {
            let parsed = parse_linking_for(&script(kind), None, false, lld).unwrap();
            assert_eq!(parsed.sections.unwrap().output(b".X").unwrap().sh_type, Some(want));
        }
    }
    assert!(parse_linking_for(&script("SHT_STRTAB"), None, false, false).is_ok(), "GNU ld accepts SHT_STRTAB");
    assert!(parse_linking_for(&script("SHT_STRTAB"), None, false, true).is_err(), "ld.lld rejects SHT_STRTAB");
}
