//! Earlier unconditional script assignments remain defined during extraction replay.
use bald_script_expr::Expr;
use bald_script_sections::Sections;
use rustc_hash::FxHashSet;

pub(super) fn queried(script: Option<&Sections>) -> FxHashSet<Vec<u8>> {
    let names = std::cell::RefCell::new(FxHashSet::default());
    if let Some(script) = script.filter(|script| !script.lld) {
        for assignment in script.symbol_assignments() {
            assignment.expr.any(&|expr| {
                if let Expr::Defined(name) = expr {
                    names.borrow_mut().insert(name.as_bytes().to_vec());
                }
                false
            });
        }
    }
    names.into_inner()
}

/// Only GNU extraction predicates enter here; input-dependent tests stay dynamic.
#[expect(clippy::wildcard_enum_match_arm)]
pub(super) fn freeze(expr: &mut Expr, prior: &FxHashSet<Vec<u8>>) {
    match expr {
        Expr::Defined(name) if prior.contains(name.as_bytes()) => *expr = Expr::Num(1),
        Expr::Neg(a)
        | Expr::Not(a)
        | Expr::LogicalNot(a)
        | Expr::Log2Ceil(a)
        | Expr::Absolute(a)
        | Expr::CommandLine(a) => freeze(a, prior),
        Expr::Bin(_, a, b) | Expr::Max(a, b) | Expr::Min(a, b) => {
            freeze(a, prior);
            freeze(b, prior);
        }
        Expr::Chain(first, rest) => {
            freeze(first, prior);
            for (_, expr) in rest {
                freeze(expr, prior);
            }
        }
        Expr::Cond(a, b, c) => {
            freeze(a, prior);
            freeze(b, prior);
            freeze(c, prior);
        }
        _ => {}
    }
}
