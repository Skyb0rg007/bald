//! Classify location-counter operations whose operands are known before layout.
use bald_script_expr::{Assign, BinOp, Env, Expr, eval};

pub enum DotStep {
    Align(u64),
    Advance(u64),
}

/// Only literal arithmetic and page-size constants can be folded during binning.
fn constant(expr: &Expr) -> bool {
    match expr {
        Expr::Num(_) | Expr::Constant(_) => true,
        Expr::Neg(a)
        | Expr::Not(a)
        | Expr::LogicalNot(a)
        | Expr::Log2Ceil(a)
        | Expr::Absolute(a)
        | Expr::Assert(a, _) => constant(a),
        Expr::Bin(_, a, b) | Expr::Max(a, b) | Expr::Min(a, b) => constant(a) && constant(b),
        Expr::Chain(a, rest) => constant(a) && rest.iter().all(|(_, b)| constant(b)),
        Expr::Cond(c, a, b) => constant(c) && constant(a) && constant(b),
        Expr::Align(Some(a), b) => constant(a) && constant(b),
        _ => false,
    }
}

/// Keep section sizes, symbols and counter-dependent operands for the layout pass.
pub fn dot_step(assignment: &Assign, env: &dyn Env) -> Option<DotStep> {
    debug_assert!(assignment.is_dot());
    let value = |expr: &Expr| constant(expr).then(|| eval(expr, env).ok()).flatten();
    match &assignment.expr {
        Expr::Align(None, a) => Some(DotStep::Align(value(a)?)),
        Expr::Align(Some(v), a) if **v == Expr::Dot => Some(DotStep::Align(value(a)?)),
        Expr::Bin(BinOp::Add, a, b) if **a == Expr::Dot => {
            let advance = value(b)?;
            // Wrapped displacements need the placed address to detect a backwards move.
            (advance <= i64::MAX as u64).then_some(DotStep::Advance(advance))
        }
        _ => None,
    }
}
