use bald_script_env::BaseEnv;
use bald_script_expr::Expr;
use bald_script_expr::eval::{SymbolSection, eval_in};

struct Context {
    lld: bool,
    start: Option<u64>,
}
impl BaseEnv for Context {
    fn headers_size(&self) -> u64 {
        0x100
    }
    fn max_page_size(&self) -> u64 {
        0x1000
    }
    fn common_page_size(&self) -> u64 {
        0x1000
    }
    fn lld(&self) -> bool {
        self.lld
    }
    fn dot(&self) -> u64 {
        0x20000
    }
    fn symbol(&self, _: &[u8]) -> Option<u64> {
        None
    }
    fn section(&self, name: &[u8]) -> Option<(u64, u64)> {
        (name == b".data").then_some((0x20000, 8))
    }
    fn region(&self, _: &[u8]) -> Option<(u64, u64)> {
        Some((0x1000, 0x100000))
    }
    fn segment_start(&self, _: &str) -> Option<u64> {
        self.start
    }
}
fn segment(default: Expr) -> Expr {
    Expr::SegmentStart("text-segment".into(), Box::new(default))
}

#[test]
fn lld_preserves_the_default_expression_base() {
    let env = Context {
        lld: true,
        start: None,
    };
    let section = SymbolSection::BodyDot(env.section_identity(b".data"));
    assert_eq!(
        eval_in(&segment(Expr::Dot), &env, Some(".data")).unwrap(),
        (0x20000, section)
    );
    for (expr, value) in [
        (Expr::Num(0x70000), 0x70000),
        (Expr::Absolute(Box::new(Expr::Dot)), 0x20000),
    ] {
        assert_eq!(
            eval_in(&segment(expr), &env, Some(".data")).unwrap(),
            (value, SymbolSection::Absolute)
        );
    }
    assert_eq!(
        eval_in(&Expr::Origin("RAM".into()), &env, Some(".data")).unwrap(),
        (0x1000, SymbolSection::Absolute)
    );
}
#[test]
fn lld_ignores_the_explicit_segment_base_and_evaluates_the_default() {
    let env = Context {
        lld: true,
        start: Some(0x90000),
    };
    assert_eq!(
        eval_in(&segment(Expr::Num(0x70000)), &env, Some(".data")).unwrap(),
        (0x70000, SymbolSection::Absolute)
    );
    assert!(eval_in(&segment(Expr::Sym("undefined".into())), &env, Some(".data")).is_err());
}
#[test]
fn gnu_explicit_segment_base_skips_the_unused_default() {
    let env = Context {
        lld: false,
        start: Some(0x90000),
    };
    assert_eq!(
        eval_in(&segment(Expr::Sym("undefined".into())), &env, Some(".data")).unwrap(),
        (
            0x90000,
            SymbolSection::Section(env.section_identity(b".data"))
        )
    );
}
#[test]
fn gnu_retains_its_section_relative_builtin_policy() {
    let env = Context {
        lld: false,
        start: None,
    };
    let section = SymbolSection::Section(env.section_identity(b".data"));
    for (expr, value) in [
        (Expr::Origin("RAM".into()), 0x1000),
        (segment(Expr::Num(0x70000)), 0x70000),
        (segment(Expr::Dot), 0),
    ] {
        assert_eq!(
            eval_in(&expr, &env, Some(".data")).unwrap(),
            (value, section.clone())
        );
    }
}

#[test]
fn lld_loadaddr_discards_condition_dot_provenance() {
    let env = Context {
        lld: true,
        start: None,
    };
    for condition in [Expr::Dot, Expr::Num(1)] {
        let expr = Expr::Cond(
            Box::new(condition),
            Box::new(Expr::LoadAddr(".data".into())),
            Box::new(Expr::Num(0)),
        );
        for section in [None, Some(".data")] {
            assert_eq!(
                eval_in(&expr, &env, section).unwrap(),
                (0x20000, SymbolSection::Absolute)
            );
        }
    }
}
