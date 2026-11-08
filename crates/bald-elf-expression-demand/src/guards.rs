//! Earlier unconditional script assignments remain defined during extraction replay.
use bald_script_expr::Expr;
/// Only GNU extraction predicates enter here; input-dependent tests stay dynamic.
#[expect(clippy::wildcard_enum_match_arm)]
pub(super) fn freeze(expr: &mut Expr, prior: &impl Fn(&[u8]) -> bool) {
    match expr {
        Expr::Defined(name) if prior(name.as_bytes()) => *expr = Expr::Num(1),
        Expr::Neg(a)
        | Expr::Not(a)
        | Expr::LogicalNot(a)
        | Expr::Log2Ceil(a)
        | Expr::Absolute(a)
        | Expr::CommandLine(a)
        | Expr::SegmentStart(_, a)
        | Expr::Assert(a, _)
        | Expr::DataSegmentEnd(a) => freeze(a, prior),
        Expr::Bin(_, a, b)
        | Expr::Max(a, b)
        | Expr::Min(a, b)
        | Expr::DataSegmentAlign(a, b)
        | Expr::DataSegmentRelroEnd(a, b) => {
            freeze(a, prior);
            freeze(b, prior);
        }
        Expr::Align(value, alignment) => {
            if let Some(value) = value {
                freeze(value, prior);
            }
            freeze(alignment, prior);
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
