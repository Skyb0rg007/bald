use bald_script_parse::{parse, parse_linking_for};

fn parse_for(text: &str, lld: bool) -> bald_script_types::Script {
    parse_linking_for(text, None, false, lld).unwrap()
}

#[test]
fn output_format_requires_one_or_three_comma_separated_names() {
    for lld in [false, true] {
        for args in [
            "",
            "\"elf64-x86-64\",",
            "\"a\",\"b\"",
            "a b",
            "\"a\",,\"b\"",
            "\"a\",\"b\",\"c\",\"d\"",
        ] {
            assert!(
                parse_linking_for(&format!("OUTPUT_FORMAT({args})"), None, false, lld).is_err(),
                "{args}"
            );
        }
        assert_eq!(
            parse_for("OUTPUT_FORMAT(a , b , c)", lld).target_constraints,
            ["a,b,c"]
        );
    }
}

#[test]
fn frontend_specific_top_level_directives_are_gated() {
    for text in [
        "FORCE_COMMON_ALLOCATION",
        "FORCE_GROUP_ALLOCATION",
        "LD_FEATURE(\"SANE_EXPR\")",
    ] {
        assert!(
            parse_linking_for(text, None, false, true).is_err(),
            "{text}"
        );
        assert!(parse(text).is_ok(), "{text}");
    }
    let text = "OVERWRITE_SECTIONS { .extra : { BYTE(1) } }";
    assert!(parse(text).is_err());
    assert!(parse_linking_for(text, None, false, true).is_ok());
}

#[test]
fn target_validation_preserves_frontend_and_application_policy() {
    for name in ["elf", "elfgarbage", "elf_i386", "elf64-x86-64-typo"] {
        assert_eq!(
            parse_for(&format!("TARGET({name})"), false)
                .invalid_target
                .as_deref(),
            Some(name)
        );
        assert!(
            parse_for(&format!("TARGET({name})"), true)
                .invalid_target
                .is_none()
        );
    }
    assert!(parse_for("TARGET(default)", false).invalid_target.is_none());
    assert!(parse_linking_for("TARGET(default)", None, false, true).is_err());
    let script = parse_for(
        "TARGET(binary) INPUT(blob) TARGET(elf64-x86-64) INPUT(object)",
        false,
    );
    assert!(script.inputs[0].binary);
    assert!(!script.inputs[1].binary);
}

#[test]
fn gnu_phdr_types_accept_expressions_with_script_mode_radix() {
    for (expression, expected) in [
        ("PT_LOAD", 1),
        ("(PT_LOAD)", 1),
        ("(1 + 0)", 1),
        ("(1 << 0)", 1),
        ("(3 & 1)", 1),
        ("(0 ? 2 : 1)", 1),
        ("010", 8),
        ("(010 + 0)", 8),
        ("08", 0),
        ("010K", 8192),
        ("(0 ? . : 1)", 1),
        ("(1 || .)", 1),
        ("(0 && .)", 0),
        ("ALIGN(1,1)", 1),
        ("0x100000001", 1),
        ("-1", u32::MAX),
    ] {
        let script = parse(&format!(
            "PHDRS {{ text {expression} FLAGS(5); }} SECTIONS {{ .text : {{ *(.text) }} :text }}"
        ))
        .unwrap();
        assert_eq!(
            script.sections.unwrap().phdrs()[0].p_type,
            expected,
            "{expression}"
        );
    }
    for expression in [
        "foo",
        "(foo)",
        "(1 +)",
        "(PT_LOAD + 0)",
        "1 + PT_LOAD",
        ".",
        "(.)",
        "SIZEOF_HEADERS",
        "ALIGN(1)",
        "ALIGNOF(.absent)",
    ] {
        assert!(
            parse(&format!("foo = 1; PHDRS {{ text {expression}; }}")).is_err(),
            "{expression}"
        );
    }
    // Leading-zero PHDR literals share the GNU expression octal conversion.
    let expr = bald_script_parse::parse_expression("010").unwrap();
    assert!(matches!(expr, bald_script_expr::Expr::Num(8)));
    assert!(parse_linking_for("PHDRS { text (1 + 0); }", None, false, true).is_err());
}

#[test]
fn output_format_unquoted_commas_follow_frontend_lexing() {
    for source in [
        "OUTPUT_FORMAT(\"elf64-x86-64,elf64-x86-64,elf64-x86-64\")",
        "OUTPUT_FORMAT(elf64-x86-64,elf64-x86-64,elf64-x86-64)",
    ] {
        assert!(parse(source).unwrap().invalid_output_format.is_some());
    }
    assert!(parse("OUTPUT_FORMAT(elf64-x86-64, elf64-x86-64, elf64-x86-64)").is_err());
    assert!(
        parse_linking_for(
            "OUTPUT_FORMAT(elf64-x86-64,elf64-x86-64,elf64-x86-64)",
            None,
            false,
            true
        )
        .is_ok()
    );
    assert!(parse("OUTPUT_FORMAT(elf64-x86-64 , elf64-x86-64 , elf64-x86-64)").is_ok());
}

#[test]
fn output_format_skips_noise_before_quoted_names() {
    assert!(parse("OUTPUT_FORMAT( /* first */ \"elf64-x86-64\", /* second */ \"elf64-x86-64\", \"elf64-x86-64\")").is_ok());
}

#[test]
fn gnu_unknown_non_elf_targets_defer_validation_to_explicit_application() {
    assert_eq!(
        parse_for("TARGET(garbage)", false)
            .invalid_target
            .as_deref(),
        Some("garbage")
    );
    assert!(parse_linking_for("TARGET(garbage)", None, false, true).is_err());
}

#[test]
fn target_state_tracks_use_and_resets() {
    let script = parse_for("TARGET(garbage) TARGET(default) INPUT(entry.o)", false);
    assert!(script.invalid_target.is_none());
    assert!(!script.invalid_input_target);
    let script = parse_for("TARGET(garbage) INPUT(entry.o) TARGET(default)", false);
    assert!(script.invalid_target.is_none());
    assert!(script.invalid_input_target);
}
