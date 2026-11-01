//! Classify location-counter operations whose operands are known before layout.
use bald_script_env::Env;
use bald_script_expr::{Assign, Expr, eval};
use bald_script_operators::{BinOp, alignment};

pub enum DotStep {
    Align(u64),
    Advance(u64),
}

/// Only literal arithmetic and page-size constants can be folded during binning.
#[expect(clippy::wildcard_enum_match_arm)]
pub fn constant(expr: &Expr) -> bool {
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
#[expect(clippy::wildcard_enum_match_arm)]
pub fn dot_step(assignment: &Assign, env: &dyn Env) -> Option<DotStep> {
    debug_assert!(assignment.is_dot());
    if !env.lld() && assignment.expr.any(&|e| matches!(e, Expr::Absolute(_))) {
        return None;
    }
    let value = |expr: &Expr| constant(expr).then(|| eval(expr, env).ok()).flatten();
    match &assignment.expr {
        Expr::Align(None, a) => Some(DotStep::Align(alignment(value(a)?, env.lld()).ok()?)),
        // `ALIGN(., n)` aligns the section-relative value of `.`, not the
        // address: only layout knows where the section starts.
        Expr::Bin(BinOp::Add, a, b) if **a == Expr::Dot => {
            let advance = value(b)?;
            // Wrapped displacements need the placed address to detect a backwards move.
            (advance <= i64::MAX as u64).then_some(DotStep::Advance(advance))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{DotStep, Expr, dot_step};
    use bald_script_expr::{Assign, AssignId, ConstEnv};

    fn step(expr: Expr) -> Option<DotStep> {
        let env = ConstEnv {
            lld: false,
            max_page_size: 0x1000,
            common_page_size: 0x1000,
        };
        let assignment = Assign {
            wrapped_name: None,
            id: AssignId::from_u32(0),
            name: ".".into(),
            expr,
            overlay_boundary: false,
            provide: false,
            hidden: false,
        };
        dot_step(&assignment, &env)
    }

    #[test]
    fn align_of_dot_is_left_to_layout() {
        let n = || Box::new(Expr::Num(16));
        assert!(matches!(
            step(Expr::Align(None, n())),
            Some(DotStep::Align(16))
        ));
        assert!(step(Expr::Align(Some(Box::new(Expr::Dot)), n())).is_none());
    }
}
