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

/// DATA_SEGMENT_ALIGN arithmetic, retaining GNU replay and LLD span policy.
#[inline]
pub fn data_segment_base(
    dot: u64,
    max: u64,
    lld: bool,
    relro_enabled: bool,
    adjustment: Option<bald_script_relro_types::RelroAdjustment>,
) -> u64 {
    use bald_arithmetic::wrapping_align_up_pow2 as align_up;
    use bald_script_relro_types::RelroAdjustment;
    // GNU rounds arbitrary page sizes arithmetically. LLD uses its
    // bit-mask alignTo formula even for non-power-of-two operands.
    let round = |value| {
        if max.is_power_of_two() {
            align_up(value, max)
        } else {
            align_n(value, max)
        }
    };
    if lld && !max.is_power_of_two() {
        dot.wrapping_add(max - 1) & !(max - 1)
    } else {
        match adjustment {
            // GNU replays a fixed start; LLD retains its measured span.
            Some(RelroAdjustment::Start(original, start)) if round(dot) == original => start,
            Some(RelroAdjustment::Start(..)) => round(dot),
            Some(RelroAdjustment::Span(len, align)) => {
                let start = round(dot);
                let start = if max.is_power_of_two() {
                    start
                } else {
                    align_up(start, align.max(1))
                };
                let end = start.wrapping_add(len);
                let bump = (end.wrapping_add(max - 1) & !(max - 1)).wrapping_sub(end);
                start.wrapping_add(bump & !(align.max(1) - 1))
            }
            // Keep the page offset until the RELRO length is known.
            None if !lld && relro_enabled => round(dot),
            None => round(dot).wrapping_add(dot & (max - 1)),
        }
    }
}

/// LLVM's output-section offset -1 denotes that section's end.
#[inline]
pub fn section_offset_value(offset: u64, size: u64) -> u64 {
    if offset == u64::MAX { size } else { offset }
}
