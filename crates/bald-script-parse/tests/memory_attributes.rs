use bald_script_parse::parse_linking_for;

#[test]
fn attribute_tokens_keep_frontend_whitespace_quotes_comments_and_negation() {
    for lld in [false, true] {
        for include in [false, true] {
            for (attribute, gnu, llvm) in [
                ("r", true, true),
                ("rw", true, true),
                ("R W", true, false),
                ("r w", true, false),
                ("r\tw", true, false),
                ("r\nw", true, false),
                ("r ! w", true, false),
                ("r!w!x", true, true),
                ("r!!w", false, true),
                ("r! !w", false, false),
                ("\"r!!w\"", true, false),
                ("\"rw\"", true, false),
                ("\"l\"", true, false),
                ("i", true, false),
                ("I", true, false),
                ("l", false, false),
                ("L", true, false),
                ("!", false, true),
                ("!!", false, true),
                ("", false, false),
                ("r/**/w", false, false),
                ("r/**/", false, false),
                ("r /**/ w", true, false),
                ("/**/rw", true, true),
                ("r,w", false, false),
                ("z", false, false),
            ] {
                let text = format!(
                    "MEMORY {{ ram ({attribute}) : ORIGIN = 0x400000, LENGTH = 0x10000 }} SECTIONS {{ .text : {{ *(.text) }} >ram }}"
                );
                let load = |_: &std::path::Path| Ok(text.as_bytes().to_vec());
                let source = if include { "INCLUDE attrs.ld" } else { &text };
                assert_eq!(
                    parse_linking_for(source, Some(&load), false, lld).is_ok(),
                    if lld { llvm } else { gnu },
                    "lld={lld}, include={include}, ({attribute})"
                );
            }
        }
    }
}

#[test]
fn automatic_region_selection_uses_frontend_capabilities_and_toggle_state() {
    for lld in [false, true] {
        for (attribute, writable, executable, initialized, gnu, llvm) in [
            ("w", false, false, true, true, false),
            ("w", true, false, true, true, true),
            ("w", false, true, true, false, false),
            ("w", true, false, false, true, true),
            ("r!w", false, false, true, false, true),
            ("r!w!x", false, true, true, false, true),
            ("r!w!x", false, false, true, false, true),
            ("r!w!x", true, false, true, false, false),
        ] {
            let text = format!(
                "MEMORY {{ first ({attribute}) : ORIGIN = 0x500000, LENGTH = 0x10000 fallback (a) : ORIGIN = 0x600000, LENGTH = 0x10000 }}"
            );
            let sections = parse_linking_for(&text, None, false, lld)
                .unwrap()
                .sections
                .unwrap();
            let first = if lld { llvm } else { gnu };
            assert_eq!(
                sections.implicit_region(writable, true, executable, initialized),
                Some(if first {
                    b"first".as_slice()
                } else {
                    b"fallback"
                }),
                "lld={lld}, ({attribute}), w={writable}, x={executable}, i={initialized}"
            );
        }
    }
    for attribute in ["r!!w", "r!w!x"] {
        let text =
            format!("MEMORY {{ first ({attribute}) : ORIGIN = 0x500000, LENGTH = 0x10000 }}");
        let sections = parse_linking_for(&text, None, false, true)
            .unwrap()
            .sections
            .unwrap();
        assert_eq!(
            sections.implicit_region(false, true, true, true),
            Some(b"first".as_slice())
        );
    }
}

#[test]
fn duplicate_region_attributes_follow_frontend_redeclaration_policy() {
    let text = "MEMORY { first (r) : ORIGIN = 0x500000, LENGTH = 0x10000 first (w) : ORIGIN = 0x600000, LENGTH = 0x20000 }";
    assert!(parse_linking_for(text, None, false, true).is_err());
    let sections = parse_linking_for(text, None, false, false)
        .unwrap()
        .sections
        .unwrap();
    assert_eq!(sections.regions().len(), 1);
    assert_eq!(
        sections.regions()[0].origin,
        bald_script_expr::Expr::Num(0x600000)
    );
    assert_eq!(
        sections.implicit_region(false, true, false, true),
        Some(b"first".as_slice())
    );
    assert_eq!(
        sections.implicit_region(true, true, false, true),
        Some(b"first".as_slice())
    );
}
