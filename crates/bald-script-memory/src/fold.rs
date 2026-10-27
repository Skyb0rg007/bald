//! MEMORY field/symbol cursor phases, without changing ordinary evaluation.
use anyhow::Result;
use bald_script_env::Env;
use bald_script_expr::Expr;

#[expect(clippy::wildcard_enum_match_arm)]
pub(super) fn evaluate(expression: &Expr, env: &dyn Env, symbol: bool, cursor: u64) -> Result<u64> {
    let lld = env.lld();
    let dot = !lld || symbol;
    if expression.any(&|expression| match expression {
        Expr::Dot => dot,
        Expr::Align(None, _) => lld,
        _ => false,
    }) {
        let mut expression = expression.clone();
        fold(
            &mut expression,
            dot,
            lld.then_some(if symbol { 0 } else { cursor }),
        );
        bald_script_expr::eval(&expression, env).map_err(Into::into)
    } else {
        bald_script_expr::eval(expression, env).map_err(Into::into)
    }
}
#[expect(clippy::wildcard_enum_match_arm)]
fn fold(expression: &mut Expr, dot: bool, implicit_align: Option<u64>) {
    match expression {
        Expr::Dot if dot => *expression = Expr::Num(0),
        Expr::Bin(_, left, right)
        | Expr::Max(left, right)
        | Expr::Min(left, right)
        | Expr::DataSegmentAlign(left, right)
        | Expr::DataSegmentRelroEnd(left, right) => {
            fold(left, dot, implicit_align);
            fold(right, dot, implicit_align);
        }
        Expr::Chain(first, rest) => {
            fold(first, dot, implicit_align);
            for (_, expression) in rest {
                fold(expression, dot, implicit_align);
            }
        }
        Expr::Neg(value)
        | Expr::Not(value)
        | Expr::LogicalNot(value)
        | Expr::Absolute(value)
        | Expr::Log2Ceil(value)
        | Expr::SegmentStart(_, value)
        | Expr::Assert(value, _)
        | Expr::DataSegmentEnd(value) => fold(value, dot, implicit_align),
        Expr::Cond(condition, yes, no) => {
            fold(condition, dot, implicit_align);
            fold(yes, dot, implicit_align);
            fold(no, dot, implicit_align);
        }
        Expr::Align(value, alignment) => {
            if let Some(cursor) = implicit_align
                && value.is_none()
            {
                *value = Some(Box::new(Expr::Num(cursor)));
            }
            if let Some(value) = value {
                fold(value, dot, implicit_align);
            }
            fold(alignment, dot, implicit_align);
        }
        _ => {}
    }
}
