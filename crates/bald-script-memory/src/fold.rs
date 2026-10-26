//! GNU MEMORY's explicit dot is constant zero; implicit cursor reads are not.
use anyhow::Result;
use bald_script_expr::{Env, Expr};

pub(super) fn evaluate(expression: &Expr, env: &dyn Env) -> Result<u64> {
    if !env.lld() && expression.any(&|expression| matches!(expression, Expr::Dot)) {
        let mut expression = expression.clone();
        fold(&mut expression);
        bald_script_expr::eval(&expression, env).map_err(Into::into)
    } else {
        bald_script_expr::eval(expression, env).map_err(Into::into)
    }
}
fn fold(expression: &mut Expr) {
    match expression {
        Expr::Dot => *expression = Expr::Num(0),
        Expr::Bin(_, left, right)
        | Expr::Max(left, right)
        | Expr::Min(left, right)
        | Expr::DataSegmentAlign(left, right)
        | Expr::DataSegmentRelroEnd(left, right) => {
            fold(left);
            fold(right);
        }
        Expr::Chain(first, rest) => {
            fold(first);
            for (_, expression) in rest {
                fold(expression);
            }
        }
        Expr::Neg(value)
        | Expr::Not(value)
        | Expr::LogicalNot(value)
        | Expr::Absolute(value)
        | Expr::Log2Ceil(value)
        | Expr::SegmentStart(_, value)
        | Expr::Assert(value, _)
        | Expr::DataSegmentEnd(value) => fold(value),
        Expr::Cond(condition, yes, no) => {
            fold(condition);
            fold(yes);
            fold(no);
        }
        Expr::Align(value, alignment) => {
            if let Some(value) = value {
                fold(value);
            }
            fold(alignment);
        }
        _ => {}
    }
}
