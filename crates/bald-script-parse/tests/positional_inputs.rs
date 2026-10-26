use bald_script_parse::parse;

#[test]
fn default_descriptions_claim_normal_inputs_before_positional_ones() {
    let mut script = parse("SECTIONS { .custom : AT(0x800000) { *(.text .text.* .unusual) } }")
        .unwrap()
        .sections
        .unwrap();
    assert!(script.place("e.o", b".text", 6).is_some());
    script.default_precedes = true;
    assert!(script.place("e.o", b".text", 6).is_none());
    assert!(script.place("e.o", b".text.fn", 6).is_none());
    assert!(script.place("e.o", b".unusual", 6).is_some());
    assert!(script.output(b".custom").unwrap().at.is_some());
}
