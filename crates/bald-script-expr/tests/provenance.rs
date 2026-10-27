use bald_script_env::{BaseEnv, SectionRef};
use bald_script_expr::Expr;
use bald_script_expr::eval::{SymbolSection, eval_in};
use bald_script_operators::BinOp;

struct Context {
    lld: bool,
    base: u64,
}
impl BaseEnv for Context {
    fn lld(&self) -> bool {
        self.lld
    }
    fn dot(&self) -> u64 {
        self.base + 16
    }
    fn dot_section(&self) -> Option<SectionRef> {
        Some(".text".into())
    }
    fn symbol(&self, _: &[u8]) -> Option<u64> {
        Some(self.base)
    }
    fn symbol_from_dot(&self, name: &[u8]) -> bool {
        name == b"dot_alias"
    }
    fn symbol_section(&self, _: &[u8]) -> Option<SectionRef> {
        Some(".text".into())
    }
    fn section(&self, _: &[u8]) -> Option<(u64, u64)> {
        Some((self.base, 16))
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
fn abs(e: Expr) -> Expr {
    Expr::Absolute(Box::new(e))
}
fn sub(a: Expr, b: Expr) -> Expr {
    Expr::Bin(BinOp::Sub, Box::new(a), Box::new(b))
}

#[test]
fn forced_absolute_subtraction_recovers_underlying_section() {
    for lld in [false, true] {
        for base in [0x400000, 0x800000] {
            let env = Context { lld, base };
            let section = if lld {
                SymbolSection::Section(".text".into())
            } else {
                SymbolSection::Absolute
            };
            for lhs in [
                abs(Expr::Sym("start".into())),
                abs(abs(Expr::Sym("start".into()))),
            ] {
                for rhs in [
                    Expr::Num(2),
                    Expr::Sym("start".into()),
                    abs(Expr::Sym("start".into())),
                ] {
                    let expected = if matches!(rhs, Expr::Num(_)) {
                        base - 2
                    } else {
                        0
                    };
                    let expression = sub(lhs.clone(), rhs);
                    assert_eq!(bald_script_expr::eval(&expression, &env).unwrap(), expected);
                    assert_eq!(
                        eval_in(&expression, &env, None).unwrap(),
                        (expected, section.clone())
                    );
                    assert_eq!(
                        eval_in(&abs(expression), &env, None).unwrap(),
                        (expected, SymbolSection::Absolute)
                    );
                }
            }
        }
    }
}

#[test]
fn lld_dot_arithmetic_and_two_section_validation() {
    let env = Context {
        lld: true,
        base: 0x400000,
    };
    let section = SymbolSection::BodyDot(".text".into());
    assert_eq!(
        eval_in(&sub(Expr::Dot, Expr::Num(2)), &env, None).unwrap(),
        (0x40000e, section)
    );
    assert_eq!(
        eval_in(&sub(Expr::Sym("start".into()), Expr::Dot), &env, None).unwrap(),
        (u64::MAX - 15, SymbolSection::Absolute)
    );
    for op in [BinOp::Add, BinOp::And, BinOp::Or, BinOp::Xor] {
        let expression = Expr::Bin(op, Box::new(Expr::Dot), Box::new(Expr::Sym("start".into())));
        assert!(eval_in(&expression, &env, None).is_err());
        assert!(bald_script_expr::eval(&expression, &env).is_err());
    }
}

#[test]
fn gnu_data_segment_end_evaluates_operand_before_returning_body_zero() {
    let env = Context {
        lld: false,
        base: 0x400000,
    };
    let end = |e| Expr::DataSegmentEnd(Box::new(e));
    assert_eq!(
        eval_in(&end(Expr::Dot), &env, Some(".text")).unwrap(),
        (0, SymbolSection::Absolute)
    );
    let invalid = Expr::Bin(BinOp::Div, Box::new(Expr::Num(1)), Box::new(Expr::Num(0)));
    assert!(eval_in(&end(invalid), &env, Some(".text")).is_err());
}

#[test]
fn lld_dot_origin_survives_arithmetic_alignment_and_selected_branches() {
    let env = Context {
        lld: true,
        base: 0x400000,
    };
    let add = |a, b| Expr::Bin(BinOp::Add, Box::new(a), Box::new(b));
    for expression in [
        Expr::Dot,
        add(Expr::Dot, Expr::Num(0)),
        add(Expr::Num(0), Expr::Dot),
        Expr::Align(Some(Box::new(Expr::Dot)), Box::new(Expr::Num(16))),
        Expr::Cond(
            Box::new(Expr::Num(1)),
            Box::new(Expr::Dot),
            Box::new(Expr::Sym("start".into())),
        ),
    ] {
        assert_eq!(
            eval_in(&expression, &env, Some(".text")).unwrap(),
            (0x400010, SymbolSection::BodyDot(".text".into()))
        );
    }
    for expression in [
        Expr::Sym("start".into()),
        Expr::Addr(".text".into()),
        Expr::Cond(
            Box::new(Expr::Num(0)),
            Box::new(Expr::Dot),
            Box::new(Expr::Sym("start".into())),
        ),
    ] {
        assert_eq!(
            eval_in(&expression, &env, Some(".text")).unwrap(),
            (0x400000, SymbolSection::Section(".text".into()))
        );
    }
}

#[test]
fn lld_aliases_preserve_dot_origin_without_changing_their_address_or_section() {
    let env = Context {
        lld: true,
        base: 0x400000,
    };
    for expression in [
        Expr::Sym("dot_alias".into()),
        Expr::Bin(
            BinOp::Add,
            Box::new(Expr::Sym("dot_alias".into())),
            Box::new(Expr::Num(0)),
        ),
    ] {
        assert_eq!(
            eval_in(&expression, &env, Some(".text")).unwrap(),
            (0x400000, SymbolSection::BodyDot(".text".into()))
        );
    }
}
