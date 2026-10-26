use bald_script_expr::{ConstEnv, Expr};
use bald_script_parse::parse_linking_for;

fn flags(text: &str, lld: bool) -> Expr {
    parse_linking_for(
        &format!("PHDRS {{ text PT_LOAD {text}; }} SECTIONS {{ .text : {{ BYTE(1) }} }}"),
        None,
        false,
        lld,
    )
    .unwrap()
    .sections
    .unwrap()
    .phdrs()[0]
        .flags
        .clone()
        .unwrap()
}

#[test]
fn repeated_permissions_keep_first_gnu_and_last_lld() {
    for (text, gnu, lld) in [
        ("FLAGS(5) FLAGS(4)", 5, 4),
        ("FLAGS(4) FLAGS(5)", 4, 5),
        ("FLAGS(5) AT(7) FLAGS(4) FLAGS(6)", 5, 6),
        ("FLAGS(5) FLAGS(5)", 5, 5),
    ] {
        for (mode, expected) in [(false, gnu), (true, lld)] {
            let env = ConstEnv {
                lld: mode,
                max_page_size: 4096,
                common_page_size: 4096,
            };
            assert_eq!(
                bald_script_expr::eval(&flags(text, mode), &env).unwrap(),
                expected
            );
        }
    }
}

#[test]
fn discarded_permissions_preserve_frontend_diagnostics() {
    for text in ["FLAGS(missing) FLAGS(5)", "FLAGS(1 / missing) FLAGS(5)"] {
        let env = ConstEnv {
            lld: true,
            max_page_size: 4096,
            common_page_size: 4096,
        };
        assert!(bald_script_expr::eval(&flags(text, true), &env).is_err());
    }
    let env = ConstEnv {
        lld: false,
        max_page_size: 4096,
        common_page_size: 4096,
    };
    assert_eq!(
        bald_script_expr::eval(&flags("FLAGS(5) FLAGS(missing)", false), &env).unwrap(),
        5
    );
}

#[test]
fn repeated_physical_addresses_keep_frontend_selected_expression() {
    for lld in [false, true] {
        let script = parse_linking_for(
            "PHDRS { text PT_LOAD AT(8) FLAGS(5) AT(9) AT(10); } SECTIONS { .text : { BYTE(1) } }",
            None,
            false,
            lld,
        )
        .unwrap();
        assert_eq!(
            script.sections.unwrap().phdrs()[0].at,
            Some(Expr::Num(if lld { 10 } else { 8 }))
        );
    }
}

#[test]
fn discarded_constant_arithmetic_still_uses_frontend_folding() {
    for lld in [false, true] {
        let text = "PHDRS { text PT_LOAD FLAGS(1 / 0) FLAGS(5); } SECTIONS { .text : { BYTE(1) } }";
        // GNU folds constant arithmetic during parsing. LLD checks all FLAGS
        // operands when their early environment is evaluated.
        if !lld {
            assert!(parse_linking_for(text, None, false, lld).is_err());
        }
    }
    let env = ConstEnv {
        lld: true,
        max_page_size: 4096,
        common_page_size: 4096,
    };
    assert!(bald_script_expr::eval(&flags("FLAGS(1 / 0) FLAGS(5)", true), &env).is_err());
}

#[test]
fn many_repeated_permissions_use_a_flat_evaluation_chain() {
    let text = "FLAGS(0 ? missing : 5) ".repeat(4096);
    let expression = flags(&text, true);
    let env = ConstEnv {
        lld: true,
        max_page_size: 4096,
        common_page_size: 4096,
    };
    assert_eq!(bald_script_expr::eval(&expression, &env).unwrap(), 5);
}

#[test]
fn lld_phdr_region_names_are_checked_before_later_declarations() {
    let memory =
        "MEMORY { FLASH : ORIGIN = 0x800000, LENGTH = 65536 } REGION_ALIAS(\"alias\", FLASH)";
    for option in [
        "AT(ORIGIN(FLASH))",
        "FLAGS(LENGTH(alias))",
        "FLAGS(0 ? ORIGIN(FLASH) : 5)",
        "AT(ORIGIN(FLASH)) AT(5)",
    ] {
        for memory_first in [false, true] {
            for lld in [false, true] {
                let phdr = format!("PHDRS {{ text PT_LOAD {option}; }}");
                let source = if memory_first {
                    format!("{memory} {phdr}")
                } else {
                    format!("{phdr} {memory}")
                };
                let result = parse_linking_for(
                    &format!("{source} SECTIONS {{ .text : {{ BYTE(1) }} }}"),
                    None,
                    false,
                    lld,
                );
                assert_eq!(result.is_ok(), !lld || memory_first, "{source}: {result:?}");
            }
        }
    }
}
