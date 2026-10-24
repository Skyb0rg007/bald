//! Constant folding with the selected linker-script arithmetic dialect.

use bald_script_expr::{ConstEnv, Expr, eval};
use bald_script_operators::BinOp;

/// Fold the constant parts of an expression into numbers, as ld's parser
/// does: a node whose operands are all numbers becomes one, except `ALIGN`,
/// `ABSOLUTE`, `NEXT` and the `DATA_SEGMENT` commands. It matters because a
/// folded node then reads like any written number — an absolute address
/// outside sections — where `LOG2CEIL` or a comparison left alone would
/// yield a plain number.
pub fn fold_constants(e: Expr) -> bald_error::Result<Expr> {
    fold_constants_for(e, false)
}

pub fn fold_constants_for(e: Expr, lld: bool) -> bald_error::Result<Expr> {
    let fold = |e: Box<Expr>| fold_constants_for(*e, lld).map(Box::new);
    let e = match e {
        Expr::Neg(a) => Expr::Neg(fold(a)?),
        Expr::Not(a) => Expr::Not(fold(a)?),
        Expr::LogicalNot(a) => Expr::LogicalNot(fold(a)?),
        Expr::Log2Ceil(a) => Expr::Log2Ceil(fold(a)?),
        Expr::Bin(op, a, b) => Expr::Bin(op, fold(a)?, fold(b)?),
        Expr::Max(a, b) => Expr::Max(fold(a)?, fold(b)?),
        Expr::Min(a, b) => Expr::Min(fold(a)?, fold(b)?),
        Expr::Cond(c, a, b) => Expr::Cond(fold(c)?, fold(a)?, fold(b)?),
        Expr::Chain(first, rest) => return fold_chain(*first, rest, lld),
        e => return Ok(e),
    };
    let numbers = match &e {
        Expr::Neg(a) | Expr::Not(a) | Expr::LogicalNot(a) | Expr::Log2Ceil(a) => {
            matches!(**a, Expr::Num(_))
        }
        Expr::Bin(_, a, b) | Expr::Max(a, b) | Expr::Min(a, b) => {
            matches!((&**a, &**b), (Expr::Num(_), Expr::Num(_)))
        }
        Expr::Cond(c, a, b) => matches!(
            (&**c, &**a, &**b),
            (Expr::Num(_), Expr::Num(_), Expr::Num(_))
        ),
        _ => false,
    };
    if !numbers {
        return Ok(e);
    }
    let constants = ConstEnv {
        lld,
        max_page_size: 0,
        common_page_size: 0,
    };
    match eval(&e, &constants) {
        Ok(value) => Ok(Expr::Num(value)),
        // LLD diagnoses arithmetic only when evaluation reaches it. Keep a
        // failing subtree intact so a surrounding conditional can skip it.
        Err(_) if lld => Ok(e),
        Err(error) => Err(error),
    }
}

/// A chain folds the way the nested operators it stands for would: its
/// leading run of numbers becomes one, and the rest stays as written.
fn fold_chain(first: Expr, rest: Vec<(BinOp, Expr)>, lld: bool) -> bald_error::Result<Expr> {
    let mut first = fold_constants_for(first, lld)?;
    let mut tail = Vec::with_capacity(rest.len());
    for (op, b) in rest {
        let b = fold_constants_for(b, lld)?;
        first = match (first, tail.is_empty()) {
            (Expr::Num(x), true) if matches!(b, Expr::Num(_)) => {
                fold_constants_for(Expr::Bin(op, Box::new(Expr::Num(x)), Box::new(b)), lld)?
            }
            (first, _) => {
                tail.push((op, b));
                first
            }
        };
    }
    Ok(match tail.len() {
        0 => first,
        1 => {
            let (op, b) = tail.pop().expect("one operand");
            Expr::Bin(op, Box::new(first), Box::new(b))
        }
        _ => Expr::Chain(Box::new(first), tail),
    })
}
