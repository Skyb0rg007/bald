use bald_script::{parse_expression_for, parse_linking_for};
use bald_script_env::BaseEnv;
use bald_script_expr::Expr;
use bald_script_expr::eval::{SymbolSection, eval_in};

struct Context {
    lld: bool,
    vma: u64,
    dot: u64,
}
impl BaseEnv for Context {
    fn dot(&self) -> u64 {
        self.dot
    }
    fn lld(&self) -> bool {
        self.lld
    }
    fn symbol(&self, _: &[u8]) -> Option<u64> {
        None
    }
    fn section(&self, _: &[u8]) -> Option<(u64, u64)> {
        Some((self.vma, 16))
    }
    fn region(&self, _: &[u8]) -> Option<(u64, u64)> {
        None
    }
    fn headers_size(&self) -> u64 {
        0
    }
    fn max_page_size(&self) -> u64 {
        0x1000
    }
    fn common_page_size(&self) -> u64 {
        0x1000
    }
}

#[test]
fn next_converts_section_operands_before_rounding() {
    for vma in [0x400000, 0x400004, 0x800000] {
        let env = Context {
            lld: false,
            vma,
            dot: vma + 12,
        };
        for section in [None, Some(".text")] {
            for operand in [".", "ADDR(.text)", "ABSOLUTE(.)", "8", "3"] {
                let expr = parse_expression_for(&format!("NEXT({operand})"), false).unwrap();
                let align = match operand {
                    "8" => 8,
                    "3" => 3,
                    "ADDR(.text)" => vma,
                    _ => env.dot,
                };
                let expected = env.dot.div_ceil(align) * align;
                assert_eq!(
                    eval_in(&expr, &env, section).unwrap(),
                    (expected, SymbolSection::Absolute)
                );
            }
        }
    }
}

#[test]
fn assert_value_is_frontend_specific_and_false_still_fails() {
    for lld in [false, true] {
        for vma in [0, 0x400000] {
            let env = Context {
                lld,
                vma,
                dot: vma + 12,
            };
            for section in [None, Some(".text")] {
                let expr = parse_expression_for("ASSERT(7,\"ok\")", lld).unwrap();
                let actual = eval_in(&expr, &env, section).unwrap();
                if lld {
                    assert_eq!(actual, (env.dot, SymbolSection::Absolute));
                } else {
                    assert_eq!(actual.0, 7 + if section.is_some() { vma } else { 0 });
                }
                let false_expr = parse_expression_for("ASSERT(0,\"bad\")", lld).unwrap();
                assert!(eval_in(&false_expr, &env, section).is_err());
            }
        }
    }
}

#[test]
fn expression_builtins_follow_frontend_without_memory_aliases() {
    for lld in [false, true] {
        for expr in ["NEXT(16)", "BLOCK(16)", "ABSOLUTE(NEXT(16))"] {
            assert_eq!(parse_expression_for(expr, lld).is_ok(), !lld, "{expr}");
        }
        for expr in ["org(R)", "len(R)", "ABSOLUTE(org(R))"] {
            assert!(parse_expression_for(expr, lld).is_err());
        }
        for expr in ["ALIGN(16)", "ORIGIN(R)", "LENGTH(R)"] {
            assert!(parse_expression_for(expr, lld).is_ok());
        }
        assert!(
            parse_linking_for("MEMORY { R : org = 4096, len = 4096 }", None, false, lld).is_ok()
        );
    }
}

#[test]
fn gnu_numeric_conversion_preserves_token_boundaries_and_lld_grammar() {
    for (text, gnu, lld) in [
        ("019", 1, 19),
        ("0789", 7, 789),
        ("09", 0, 9),
        ("019K", 1024, 19 * 1024),
        ("0081M", 0, 81 * 1024 * 1024),
    ] {
        assert_eq!(parse_expression_for(text, false).unwrap(), Expr::Num(gnu));
        assert_eq!(parse_expression_for(text, true).unwrap(), Expr::Num(lld));
    }
    for text in ["ffh", "FFH", "ffx", "FFX", "abh", "abcdh", "Ah"] {
        assert!(matches!(
            parse_expression_for(text, false).unwrap(),
            Expr::Num(_)
        ));
    }
    for text in ["ffx", "ffh_extra", "ffh.more", "ffh$tail", "ffhello"] {
        assert_eq!(
            parse_expression_for(text, true).unwrap(),
            Expr::Sym(text.into())
        );
    }
    for text in ["ffh_extra", "ffh.more", "ffh$tail", "ffhello"] {
        assert_eq!(
            parse_expression_for(text, false).unwrap(),
            Expr::Sym(text.into())
        );
    }
    assert!(parse_expression_for("02000000000000000000000", false).is_err());
}

#[test]
fn lld_absolute_consumers_use_addresses_after_provenance_is_retained() {
    let env = Context {
        lld: true,
        vma: 0x400004,
        dot: 0x400010,
    };
    for (text, value) in [
        ("-ADDR(.text)", 0u64.wrapping_sub(env.vma)),
        ("~ADDR(.text)", !env.vma),
        ("!ADDR(.text)", 0),
        ("MAX(ADDR(.text), 1)", env.vma),
        ("MIN(ADDR(.text), 1)", 1),
        ("MAX(ABSOLUTE(ADDR(.text)), 1)", env.vma),
        ("ABSOLUTE(ADDR(.text)) + 2", env.vma + 2),
        ("ALIGN(ABSOLUTE(ADDR(.text)), 16)", 0x400010),
    ] {
        let expr = parse_expression_for(text, true).unwrap();
        assert_eq!(eval_in(&expr, &env, None).unwrap().0, value, "{text}");
    }
}

#[test]
fn lld_data_segment_end_consumes_literal_dot_syntax() {
    for text in ["DATA_SEGMENT_END(.)", "DATA_SEGMENT_END( /*comment*/ . )"] {
        assert!(parse_expression_for(text, true).is_ok());
    }
    for text in [
        "DATA_SEGMENT_END((.))",
        "DATA_SEGMENT_END(+.)",
        "DATA_SEGMENT_END(. + 0)",
        "DATA_SEGMENT_END(ABSOLUTE(.))",
    ] {
        assert!(parse_expression_for(text, true).is_err());
        assert!(parse_expression_for(text, false).is_ok());
    }
}
