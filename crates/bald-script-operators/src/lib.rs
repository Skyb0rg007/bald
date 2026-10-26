//! Binary linker-script arithmetic, independent of section provenance.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConstantKind {
    MaxPageSize,
    CommonPageSize,
}

/// GNU alignment accepts arbitrary multiples and wraps its arithmetic.
pub fn align_n(value: u64, align: u64) -> u64 {
    if align <= 1 {
        return value;
    }
    (value.wrapping_add(align - 1) / align).wrapping_mul(align)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Shl,
    Shr,
    And,
    Or,
    Xor,
    AndAnd,
    OrOr,
    Eq,
    Ne,
    Lt,
    Gt,
    Le,
    Ge,
}

impl BinOp {
    #[inline]
    pub fn is_comparison(self) -> bool {
        matches!(
            self,
            Self::AndAnd
                | Self::OrOr
                | Self::Eq
                | Self::Ne
                | Self::Lt
                | Self::Gt
                | Self::Le
                | Self::Ge
        )
    }
}

#[inline(always)]
pub fn eval(op: BinOp, x: u64, y: u64, lld: bool) -> Result<u64, bald_error::Diagnostic> {
    Ok(match op {
        BinOp::Add => x.wrapping_add(y),
        BinOp::Sub => x.wrapping_sub(y),
        BinOp::Mul => x.wrapping_mul(y),
        BinOp::Div | BinOp::Mod if y == 0 => {
            return Err("division by zero in a script expression".into());
        }
        BinOp::Div if lld => x / y,
        BinOp::Mod if lld => x % y,
        // GNU ld divides as signed numbers.
        BinOp::Div => (x as i64).wrapping_div(y as i64) as u64,
        BinOp::Mod => (x as i64).wrapping_rem(y as i64) as u64,
        BinOp::Shl => x.wrapping_shl(y as u32),
        BinOp::Shr => x.wrapping_shr(y as u32),
        BinOp::And => x & y,
        BinOp::Or => x | y,
        BinOp::Xor => x ^ y,
        // Comparisons are unsigned, and give a plain number.
        BinOp::AndAnd => u64::from(x != 0 && y != 0),
        BinOp::OrOr => u64::from(x != 0 || y != 0),
        BinOp::Eq => u64::from(x == y),
        BinOp::Ne => u64::from(x != y),
        BinOp::Lt => u64::from(x < y),
        BinOp::Gt => u64::from(x > y),
        BinOp::Le => u64::from(x <= y),
        BinOp::Ge => u64::from(x >= y),
    })
}
