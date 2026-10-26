use bald_script_expr::Expr;

#[test]
fn trailer_clauses_follow_region_load_phdr_fill_order() {
    for lld in [false, true] {
        for trailer in [
            "",
            ">ram",
            "AT>rom",
            ":rx :aux",
            "=0x90",
            ">ram AT>rom :rx :aux =0x90",
        ] {
            let text = format!(
                "PHDRS {{ rx PT_LOAD; aux PT_NULL; }} SECTIONS {{ .text : {{ *(.text) }} {trailer} }}"
            );
            let script = bald_script::parse_linking_for(&text, None, false, lld).unwrap();
            let sections = script.sections.unwrap();
            let sec = sections.output(b".text").unwrap();
            if trailer.contains(":aux") {
                assert_eq!(sec.phdrs.len(), 2);
            }
        }
        for trailer in [
            ">ram >ram",
            ">ram >rom",
            "AT>rom AT>rom",
            "AT>rom AT>ram",
            "AT>rom >ram",
            ">ram AT>rom >ram",
            ">ram =0x90 AT>rom",
            "=0x90 =0x91",
            ":rx >ram",
            ">ram :rx AT>rom",
            "=0x90 :rx",
        ] {
            for body in [
                ".text : { *(.text) }",
                "OVERLAY 0x400000 : { .text { *(.text) } }",
            ] {
                let text = format!("SECTIONS {{ {body} {trailer} }}");
                assert!(
                    bald_script::parse_linking_for(&text, None, false, lld).is_err(),
                    "lld={lld}: {text}"
                );
            }
        }
    }
}

#[test]
fn repeated_phdr_options_keep_frontend_precedence_and_parse_discarded_syntax() {
    for lld in [false, true] {
        let script = bald_script::parse_linking_for(
            "PHDRS { text PT_LOAD FLAGS(5) AT(0x800000) FLAGS(4) AT(0x900000) FLAGS(6) AT(0xa00000); } SECTIONS { .text : { *(.text) } :text }",
            None, false, lld,
        ).unwrap();
        let sections = script.sections.unwrap();
        let phdr = &sections.phdrs()[0];
        assert_eq!(phdr.flags, Some(Expr::Num(if lld { 6 } else { 5 })));
        assert_eq!(
            phdr.at,
            Some(Expr::Num(if lld { 0xa00000 } else { 0x800000 }))
        );
        assert!(
            bald_script::parse_linking_for(
                "PHDRS { text PT_LOAD FLAGS(5) FLAGS(1 + ); }",
                None,
                false,
                lld
            )
            .is_err()
        );
    }
}

#[test]
fn lld_checks_overwritten_flags_but_not_overwritten_at() {
    let script = bald_script::parse_linking_for(
        "PHDRS { text PT_LOAD FLAGS(missing) FLAGS(5) AT(missing) AT(0x800000); } SECTIONS { .text : { *(.text) } :text }",
        None, false, true,
    ).unwrap();
    let sections = script.sections.unwrap();
    let phdr = &sections.phdrs()[0];
    assert_eq!(phdr.at, Some(Expr::Num(0x800000)));
    assert!(
        bald_script_expr::eval(
            phdr.flags.as_ref().unwrap(),
            &bald_script_expr::ConstEnv {
                lld: true,
                max_page_size: 4096,
                common_page_size: 4096,
            }
        )
        .is_err()
    );
    for option in ["FLAGS(1/0)", "AT(1/0)"] {
        let text = format!(
            "PHDRS {{ text PT_LOAD FLAGS(5) AT(0x800000) {option}; }} SECTIONS {{ .text : {{ *(.text) }} :text }}"
        );
        for lld in [false, true] {
            let parsed = bald_script::parse_linking_for(&text, None, false, lld);
            if !lld {
                assert!(parsed.is_err());
            } else {
                let sections = parsed.unwrap().sections.unwrap();
                let phdr = &sections.phdrs()[0];
                let value = if option.starts_with("AT") {
                    phdr.at.as_ref()
                } else {
                    phdr.flags.as_ref()
                };
                assert!(
                    bald_script_expr::eval(
                        value.unwrap(),
                        &bald_script_expr::ConstEnv {
                            lld: true,
                            max_page_size: 4096,
                            common_page_size: 4096,
                        }
                    )
                    .is_err()
                );
            }
        }
    }
}
