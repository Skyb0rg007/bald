use bald_script_parse::parse_linking_for;

#[test]
fn overlay_headers_follow_frontend_grammar() {
    for lld in [false, true] {
        for options in [
            "AT(1) AT(1)",
            "NOCROSSREFS NOCROSSREFS",
            "AT(1) NOCROSSREFS",
            "SUBALIGN(4) AT(1)",
            "SUBALIGN(4) SUBALIGN(4)",
        ] {
            assert!(
                parse_linking_for(
                    &format!(
                        "SECTIONS {{ OVERLAY 0x500000 : {options} {{ .one {{ BYTE(1) }} }} }}"
                    ),
                    None,
                    false,
                    lld
                )
                .is_err(),
                "lld={lld}: {options}"
            );
        }
        for options in ["", "NOCROSSREFS", "AT(1)", "NOCROSSREFS AT(1)"] {
            assert!(
                parse_linking_for(
                    &format!(
                        "SECTIONS {{ OVERLAY 0x500000 : {options} {{ .one {{ BYTE(1) }} }} }}"
                    ),
                    None,
                    false,
                    lld
                )
                .is_ok()
            );
        }
        assert_eq!(parse_linking_for("SECTIONS { OVERLAY 0x500000 : NOCROSSREFS AT(1) SUBALIGN(4) { .one { BYTE(1) } } }", None, false, lld).is_ok(), !lld);
    }
}

#[test]
fn explicit_empty_overlay_is_valid_and_load_symbols_are_gnu_only() {
    for lld in [false, true] {
        assert!(
            parse_linking_for(
                "SECTIONS { . = 0x400000; OVERLAY 0x500000 : AT(0x800000) {} after = .; }",
                None,
                false,
                lld
            )
            .is_ok()
        );
        let parsed = parse_linking_for(
            "SECTIONS { OVERLAY 0x500000 : { .one { BYTE(1) } } }",
            None,
            false,
            lld,
        )
        .unwrap();
        let sections = parsed.sections.unwrap();
        let assignments = sections.effective_assignments();
        assert_eq!(
            assignments
                .filter(|a| a.name.starts_with("__load_"))
                .count(),
            if lld { 0 } else { 2 }
        );
    }
}

#[test]
fn trailers_have_one_run_region_load_region_and_fill_in_order() {
    for lld in [false, true] {
        for trailer in [
            ">ram >ram",
            ">ram >rom",
            "AT>rom AT>rom",
            "AT>rom >ram",
            "=0x90 =0x91",
            ">ram =0x90 AT>rom",
            ":text >ram",
            ">ram :text AT>rom",
            "=0x90 :text",
        ] {
            assert!(
                parse_linking_for(
                    &format!("PHDRS {{ text PT_LOAD; other PT_NULL; }} SECTIONS {{ .one : {{ BYTE(1) }} {trailer} }}"),
                    None,
                    false,
                    lld
                )
                .is_err(),
                "lld={lld}: {trailer}"
            );
        }
        for trailer in [
            "",
            ">ram",
            "AT>rom",
            ":text :other",
            "=0x90",
            ">ram AT>rom :text =0x90",
        ] {
            assert!(
                parse_linking_for(
                    &format!("PHDRS {{ text PT_LOAD; other PT_NULL; }} SECTIONS {{ .one : {{ BYTE(1) }} {trailer} }}"),
                    None,
                    false,
                    lld
                )
                .is_ok(),
                "lld={lld}: {trailer}"
            );
        }
    }
}

#[test]
fn cross_reference_names_preserve_frontend_comma_tokens() {
    let gnu = parse_linking_for("NOCROSSREFS(.one,.two .data)", None, false, false).unwrap();
    assert_eq!(
        gnu.no_cross_refs[0]
            .sections
            .iter()
            .map(|name| name.as_bytes())
            .collect::<Vec<_>>(),
        [b".one,.two".as_slice(), b".data".as_slice()]
    );
    for text in [
        "NOCROSSREFS(, .one)",
        "NOCROSSREFS_TO(,.one)",
        "NOCROSSREFS(.one , , .two)",
    ] {
        assert!(
            parse_linking_for(text, None, false, false).is_err(),
            "{text}"
        );
    }
    let lld = parse_linking_for("NOCROSSREFS_TO(, .other .text)", None, false, true).unwrap();
    assert_eq!(lld.no_cross_refs[0].sections[0].as_bytes(), b",");
}

#[test]
fn overlay_trailers_and_member_boundaries_keep_frontend_support() {
    for lld in [false, true] {
        for tail in [":text", "=0x90", ">ram AT>rom :text =0x90"] {
            let script = format!(
                "PHDRS {{ text PT_LOAD; }} SECTIONS {{ OVERLAY 0x500000 : {{ .one {{ BYTE(1) }} }} {tail} }}"
            );
            assert_eq!(
                parse_linking_for(&script, None, false, lld).is_ok(),
                !lld,
                "lld={lld}: {tail}"
            );
        }
        for tail in ["", ">ram"] {
            let script =
                format!("SECTIONS {{ OVERLAY 0x500000 : {{ .one {{ BYTE(1) }} }} {tail} }}");
            assert!(parse_linking_for(&script, None, false, lld).is_ok());
        }
        for member in [".one { BYTE(1) } =0x90", ".one { BYTE(1) },"] {
            let script = format!("SECTIONS {{ OVERLAY 0x500000 : {{ {member} }} }}");
            assert_eq!(parse_linking_for(&script, None, false, lld).is_ok(), !lld);
        }
        for script in [
            "SECTIONS { OVERLAY 0x500000 : { ; } }",
            "SECTIONS { OVERLAY 0x500000 : { .one { BYTE(1) }; } }",
            "SECTIONS { OVERLAY 0x500000 : { .one { BYTE(1) } }; }",
        ] {
            assert!(
                parse_linking_for(script, None, false, lld).is_err(),
                "lld={lld}: {script}"
            );
        }
    }
}

#[test]
fn generated_overlay_collisions_defer_to_last_group_and_user_provides() {
    let first = "OVERLAY 0x500000 : AT(0x800000) { .one.a { BYTE(1) } }";
    let last = "OVERLAY 0x600000 : AT(0x900000) { .onea { BYTE(2) } }";
    let parsed = parse_linking_for(
        &format!("SECTIONS {{ {first} {last} }}"),
        None,
        false,
        false,
    )
    .unwrap();
    let sections = parsed.sections.unwrap();
    let boundary = sections
        .effective_assignments()
        .find(|a| a.name == "__load_start_onea")
        .unwrap();
    assert!(matches!(&boundary.expr,bald_script_expr::Expr::LoadAddr(name) if name==".onea"));
    for (before, between, after) in [
        (true, false, false),
        (false, true, false),
        (false, false, true),
    ] {
        let provide = "PROVIDE(__load_start_onea = 0x1234);";
        let parsed = parse_linking_for(
            &format!(
                "SECTIONS {{ {} {first} {} {last} {} }}",
                if before { provide } else { "" },
                if between { provide } else { "" },
                if after { provide } else { "" }
            ),
            None,
            false,
            false,
        )
        .unwrap();
        let sections = parsed.sections.unwrap();
        let boundary = sections
            .effective_assignments()
            .find(|a| a.name == "__load_start_onea")
            .unwrap();
        assert!(matches!(boundary.expr, bald_script_expr::Expr::Num(0x1234)));
    }
    let first = parse_linking_for(&format!("SECTIONS {{ {first} }}"), None, false, false)
        .unwrap()
        .sections
        .unwrap();
    let last = parse_linking_for(&format!("SECTIONS {{ {last} }}"), None, false, false)
        .unwrap()
        .sections
        .unwrap();
    let combined = bald_script_append::append(first, last);
    let boundary = combined
        .effective_assignments()
        .find(|a| a.name == "__load_start_onea")
        .unwrap();
    assert!(matches!(&boundary.expr,bald_script_expr::Expr::LoadAddr(name) if name==".onea"));
}
