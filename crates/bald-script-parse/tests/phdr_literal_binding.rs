use bald_script_expr::Expr;
use bald_script_parse::parse_linking_for;

#[test]
fn literal_phdr_operands_keep_full_values_for_their_later_phase() {
    for lld in [false, true] {
        for value in [0, 5, u64::from(u32::MAX) + 1, u64::MAX] {
            let text = format!(
                "PHDRS {{ text PT_LOAD FLAGS({value}) AT({value}); }} SECTIONS {{ .text : {{ BYTE(1) }} :text }}"
            );
            let sections = parse_linking_for(&text, None, false, lld)
                .unwrap()
                .sections
                .unwrap();
            assert_eq!(sections.phdrs()[0].flags, Some(Expr::Num(value)));
            assert_eq!(sections.phdrs()[0].at, Some(Expr::Num(value)));
        }
    }
}

#[test]
fn nonliteral_phdr_operands_still_bind_untaken_and_discarded_memory_names() {
    for options in [
        "FLAGS(0 ? ORIGIN(missing) : 5)",
        "AT(1 ? 5 : LENGTH(missing))",
        "AT(ORIGIN(missing)) AT(5)",
        "FLAGS(ORIGIN(missing)) FLAGS(5)",
    ] {
        let text = format!(
            "PHDRS {{ text PT_LOAD {options}; }} SECTIONS {{ .text : {{ BYTE(1) }} :text }}"
        );
        assert!(
            parse_linking_for(&text, None, false, true).is_err(),
            "{options}"
        );
    }
    let text = "MEMORY { ram (rwx) : ORIGIN = 0x400000, LENGTH = 0x1000 } REGION_ALIAS(\"alias\", ram) PHDRS { text PT_LOAD FLAGS(5) AT(ORIGIN(alias)); } SECTIONS { .text : { BYTE(1) } :text }";
    assert!(parse_linking_for(text, None, false, true).is_ok());
}
