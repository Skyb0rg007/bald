use bald_script_env::{BaseEnv, SectionRef, SymbolOrigin};
use bald_script_expr::Expr;
use bald_script_expr::eval::{SymbolSection, eval_in_section};
use bald_script_operators::BinOp;

struct Prefix;
impl BaseEnv for Prefix {
    fn lld(&self) -> bool {
        true
    }
    fn dot(&self) -> u64 {
        5
    }
    fn dot_provenance(&self) -> (Option<SectionRef>, bool) {
        (Some(SectionRef::Output(0)), true)
    }
    fn symbol(&self, _: &[u8]) -> Option<u64> {
        Some(7)
    }
    fn symbol_provenance(&self, _: &[u8]) -> (Option<SectionRef>, SymbolOrigin) {
        (Some(SectionRef::Output(0)), SymbolOrigin::Offset)
    }
    fn section(&self, _: &[u8]) -> Option<(u64, u64)> {
        Some((0x400000, 12))
    }
    fn section_ref(&self, _: &SectionRef) -> Option<(u64, u64)> {
        Some((0x400000, 12))
    }
    fn headers_size(&self) -> u64 {
        0
    }
    fn max_page_size(&self) -> u64 {
        4096
    }
    fn common_page_size(&self) -> u64 {
        4096
    }
}
fn abs(e: Expr) -> Expr {
    Expr::Absolute(Box::new(e))
}
fn bin(op: BinOp, a: Expr, b: Expr) -> Expr {
    Expr::Bin(op, Box::new(a), Box::new(b))
}
#[test]
fn aether_offsets_and_forced_offsets_keep_their_numeric_phase_through_arithmetic() {
    let sym = || Expr::Sym("prefix".into());
    let offset = SymbolSection::DotIn(SectionRef::Output(0));
    for (expr, value, kind) in [
        (Expr::Dot, 5, offset.clone()),
        (sym(), 7, offset.clone()),
        (bin(BinOp::Sub, Expr::Dot, Expr::Num(6)), 0, offset.clone()),
        (
            bin(
                BinOp::Add,
                bin(BinOp::Sub, Expr::Dot, Expr::Num(6)),
                Expr::Num(1),
            ),
            1,
            offset.clone(),
        ),
        (abs(sym()), 7, SymbolSection::Absolute),
        (bin(BinOp::Sub, abs(sym()), Expr::Num(1)), 6, offset.clone()),
        (
            bin(BinOp::Sub, abs(Expr::Dot), Expr::Num(1)),
            4,
            offset.clone(),
        ),
        (bin(BinOp::Add, Expr::Num(1), sym()), 8, offset.clone()),
        (bin(BinOp::Sub, sym(), sym()), 0, SymbolSection::Absolute),
        (
            bin(BinOp::Add, abs(sym()), Expr::Num(1)),
            8,
            SymbolSection::Absolute,
        ),
    ] {
        assert_eq!(
            eval_in_section(&expr, &Prefix, None).unwrap(),
            (value, kind)
        );
    }
    assert!(eval_in_section(&bin(BinOp::Add, sym(), sym()), &Prefix, None).is_err());
}
