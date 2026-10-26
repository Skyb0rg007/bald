//! Script values and relocation bases: GNU numbers, absolute addresses, and
//! section offsets follow ldexp.c; LLD arithmetic differences use the dialect flag.
use crate::{ConstantKind, Env, Expr, SectionRef};
use bald_script_operators::BinOp;
/// What a value is relative to.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Base {
    /// A plain number: relative to whatever section takes it.
    Number,
    Absolute,
    Section(SectionRef),
}
#[derive(Clone, Debug)]
struct Val {
    value: u64,
    base: Base,
}
/// The section GNU ld gives a symbol a script assigns.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum SymbolSection {
    Absolute,
    /// Absolute, but taken from `.`: ld gives it the section around that
    /// point in the image once the link is done (`Dot` until that section
    /// is known, then `DotIn`). Until then it reads as absolute.
    Dot,
    DotIn(SectionRef),
    /// Relative to this output section.
    Section(SectionRef),
}
type Error = bald_error::Diagnostic;
struct Evaluator<'a> {
    env: &'a dyn Env,
    /// The output section whose body the expression stands in; None for
    /// one outside every section (and for addresses and data commands,
    /// which ld evaluates the same way).
    section: Option<&'a SectionRef>,
    sane: bool,
    lld: bool,
    /// The value came from `.`-like operands (ld's `rel_from_abs`).
    from_dot: bool,
}
/// GNU ld's rounding, which takes any alignment, not only powers of two,
/// in its wrapping arithmetic.
pub fn align_n(value: u64, align: u64) -> u64 {
    if align <= 1 {
        return value;
    }
    (value.wrapping_add(align - 1) / align).wrapping_mul(align)
}
impl Evaluator<'_> {
    fn vma(&self, section: &SectionRef) -> u64 {
        self.env.section_ref(section).map_or(0, |(addr, _)| addr)
    }
    fn absolute(&self, v: &Val) -> u64 {
        match &v.base {
            Base::Number => match self.section {
                Some(section) => v.value.wrapping_add(self.vma(section)),
                None => v.value,
            },
            Base::Absolute => v.value,
            Base::Section(s) => v.value.wrapping_add(self.vma(s)),
        }
    }
    fn scalar(&self, v: &Val) -> u64 {
        if self.lld { self.absolute(v) } else { v.value }
    }
    fn alignment(&self, v: &Val) -> Result<u64, Error> {
        let value = self.scalar(v);
        if self.lld && value != 0 && !value.is_power_of_two() {
            return Err("alignment must be power of 2".into());
        }
        Ok(value)
    }
    fn make_abs(&mut self, v: Val) -> Val {
        self.from_dot = false;
        let value = match &v.base {
            Base::Section(s) => v.value.wrapping_add(self.vma(s)),
            _ => v.value,
        };
        Val {
            value,
            base: Base::Absolute,
        }
    }
    /// An absolute address read as an offset into the current section.
    fn rel_from_abs(&mut self, value: u64) -> Val {
        self.from_dot = true;
        match self.section {
            Some(section) => Val {
                value: value.wrapping_sub(self.vma(section)),
                base: Base::Section(section.clone()),
            },
            None => Val {
                value,
                base: Base::Absolute,
            },
        }
    }
    /// A number written in the script, or the value of an absolute symbol.
    fn number(&mut self, value: u64) -> Val {
        if self.lld {
            self.from_dot = false;
        }
        let base = if self.lld || (self.section.is_none() && !self.sane) {
            Base::Absolute
        } else {
            Base::Number
        };
        Val { value, base }
    }
    fn plain(&mut self, value: u64) -> Val {
        if self.lld {
            self.from_dot = false;
        }
        Val {
            value,
            base: if self.lld {
                Base::Absolute
            } else {
                Base::Number
            },
        }
    }
    /// Bring two operands to one section the way ld's `fold_binary` does:
    /// from different sections, both become absolute; beside a plain
    /// number, the other operand's section becomes the result's, and the
    /// left one is left a number.
    fn unify(&mut self, mut l: Val, mut r: Val) -> (Val, Val) {
        if l.base != r.base {
            if l.base != Base::Number && r.base != Base::Number {
                r = self.make_abs(r);
                l = self.make_abs(l);
            } else if r.base == Base::Number {
                r.base = std::mem::replace(&mut l.base, Base::Number);
            }
        }
        (l, r)
    }
    fn binary_right(&mut self, op: BinOp, l: Val, rhs: &Expr) -> Result<Val, Error> {
        let skip = self.lld
            && match op {
                BinOp::AndAnd => self.absolute(&l) == 0,
                BinOp::OrOr => self.absolute(&l) != 0,
                _ => false,
            };
        let r = if skip {
            self.number(u64::from(op == BinOp::OrOr))
        } else {
            self.eval(rhs)?
        };
        self.binary(op, l, r)
    }
    /// One binary operator, applied the way ld's `fold_binary` does.
    fn binary(&mut self, op: BinOp, l: Val, r: Val) -> Result<Val, Error> {
        if !self.lld {
            let (l, mut r) = self.unify(l, r);
            let value = bald_script_operators::eval(op, l.value, r.value, false)?;
            if op.is_comparison() {
                return Ok(Val {
                    value,
                    base: Base::Number,
                });
            }
            if l.base == r.base {
                r.base = self.number(0).base;
            }
            return Ok(Val {
                value,
                base: r.base,
            });
        }
        if matches!(op, BinOp::Add | BinOp::Sub) {
            // Offsets suffice when the section base cancels or is retained.
            // Avoid repeated name lookup and address conversion for `s + n`
            // and `(s + n) - s`, common in generated linker scripts.
            let value = if op == BinOp::Add {
                l.value.wrapping_add(r.value)
            } else {
                l.value.wrapping_sub(r.value)
            };
            if op == BinOp::Sub && l.base == r.base {
                return Ok(self.number(value));
            }
            if matches!(l.base, Base::Section(_)) && r.base == Base::Absolute {
                return Ok(Val {
                    value,
                    base: l.base,
                });
            }
            if op == BinOp::Add && l.base == Base::Absolute && matches!(r.base, Base::Section(_)) {
                return Ok(Val {
                    value,
                    base: r.base,
                });
            }
        }
        let value = bald_script_operators::eval(op, self.absolute(&l), self.absolute(&r), true)?;
        let base = match op {
            BinOp::Add | BinOp::And | BinOp::Or | BinOp::Xor => match (l.base, r.base) {
                (Base::Section(_), Base::Section(_)) => {
                    return Err("at least one side of the expression must be absolute".into());
                }
                (section @ Base::Section(_), _) | (_, section @ Base::Section(_)) => section,
                _ => Base::Absolute,
            },
            BinOp::Sub if !matches!(r.base, Base::Section(_)) => l.base,
            _ => Base::Absolute,
        };
        let value = match &base {
            Base::Section(section) => value.wrapping_sub(self.vma(section)),
            _ => {
                self.from_dot = false;
                value
            }
        };
        Ok(Val { value, base })
    }
    /// Leaf operands, separated to keep temporaries out of recursive eval frames.
    #[inline(never)]
    fn leaf(&mut self, e: &Expr) -> Result<Val, Error> {
        let env = self.env;
        if let Expr::Addr(name) | Expr::LoadAddr(name) | Expr::SizeOf(name) | Expr::AlignOf(name) =
            e
            && !env.section_exists(name)
        {
            if matches!(e, Expr::SizeOf(_)) && env.lld() {
                return Ok(self.number(0));
            }
            return Err(format!(
                "undefined section `{name}' referenced in expression: no output section of that name"
            )
            .into());
        }
        Ok(match e {
            Expr::Num(n) => self.number(*n),
            Expr::Dot => self.rel_from_abs(env.dot()),
            Expr::Sym(name) => match env.symbol(name) {
                Some(value) => match env.symbol_section(name) {
                    Some(section) => Val {
                        value: value.wrapping_sub(self.vma(&section)),
                        base: Base::Section(section),
                    },
                    None => self.number(value),
                },
                None if env.defers(name) => self.plain(0),
                None => {
                    return Err(format!("undefined symbol `{name}` in a script expression").into());
                }
            },
            Expr::Addr(name) => {
                if env.section(name).is_none() {
                    return Err(format!("ADDR({name}): no such output section (yet)").into());
                }
                Val {
                    value: 0,
                    base: Base::Section(env.section_identity(name)),
                }
            }
            Expr::LoadAddr(name) => Val {
                value: env
                    .section_lma(name)
                    .ok_or_else(|| format!("LOADADDR({name}): no such output section (yet)"))?,
                base: Base::Absolute,
            },
            Expr::Origin(name) => {
                let origin = env
                    .region_origin(name)
                    .ok_or_else(|| format!("ORIGIN({name}): no such memory region"))?;
                if self.lld {
                    self.number(origin)
                } else {
                    self.rel_from_abs(origin)
                }
            }
            Expr::Length(name) => self.plain(
                env.region_length(name)
                    .ok_or_else(|| format!("LENGTH({name}): no such memory region"))?,
            ),
            Expr::SizeOf(name) => {
                // LLD measures the current body as it grows, not its final extent.
                let size = match self.section {
                    Some(section) if self.lld && *section == env.section_identity(name) => {
                        env.dot().saturating_sub(self.vma(section))
                    }
                    _ => env.section(name).map_or(0, |(_, size)| size),
                };
                self.plain(size)
            }
            Expr::AlignOf(name) => self.plain(env.section_align(name).unwrap_or(0)),
            Expr::SizeOfHeaders => self.plain(env.headers_size()),
            Expr::Defined(name) => self.plain(env.defined(name).into()),
            Expr::Constant(ConstantKind::MaxPageSize) => self.plain(env.max_page_size()),
            Expr::Constant(ConstantKind::CommonPageSize) => self.plain(env.common_page_size()),
            Expr::DataSegmentAlign(..) | Expr::DataSegmentRelroEnd(..) => Val {
                value: crate::eval_segment(e, env)?,
                base: Base::Absolute,
            },
            _ => unreachable!("not a leaf: {e:?}"),
        })
    }

    fn eval(&mut self, e: &Expr) -> Result<Val, Error> {
        let env = self.env;
        Ok(match e {
            Expr::Neg(a) => {
                let v = self.eval(a)?;
                let v = if self.lld { self.make_abs(v) } else { v };
                Val {
                    value: v.value.wrapping_neg(),
                    ..v
                }
            }
            Expr::Not(a) => {
                let v = self.eval(a)?;
                let v = if self.lld { self.make_abs(v) } else { v };
                Val {
                    value: !v.value,
                    ..v
                }
            }
            Expr::LogicalNot(a) => {
                let v = self.eval(a)?;
                let v = if self.lld { self.make_abs(v) } else { v };
                Val {
                    value: (v.value == 0).into(),
                    ..v
                }
            }
            Expr::Bin(op, a, b) => {
                let l = self.eval(a)?;
                self.binary_right(*op, l, b)?
            }
            Expr::Chain(first, rest) => {
                let mut l = self.eval(first)?;
                for (op, b) in rest {
                    l = self.binary_right(*op, l, b)?;
                }
                l
            }
            Expr::Cond(c, a, b) => {
                let condition = if self.lld && matches!(c.as_ref(), Expr::Dot) {
                    // Dot is already absolute; retain its evaluator state without rebasing.
                    self.from_dot = true;
                    env.dot() != 0
                } else {
                    let condition = self.eval(c)?;
                    self.scalar(&condition) != 0
                };
                self.eval(if condition { a } else { b })?
            }
            Expr::Align(None, a) => {
                let a = self.eval(a)?;
                let value = align_n(env.dot(), self.alignment(&a)?);
                if self.lld {
                    self.number(value)
                } else {
                    self.rel_from_abs(value)
                }
            }
            Expr::Align(Some(v), a) => {
                let (v, a) = (self.eval(v)?, self.eval(a)?);
                if self.lld {
                    let value = align_n(self.absolute(&v), self.alignment(&a)?);
                    let offset = if let Base::Section(ref section) = v.base {
                        self.vma(section)
                    } else {
                        0
                    };
                    Val {
                        value: value.wrapping_sub(offset),
                        base: v.base,
                    }
                } else {
                    let (v, a) = self.unify(v, a);
                    Val {
                        value: align_n(v.value, a.value),
                        base: a.base,
                    }
                }
            }
            Expr::Max(a, b) | Expr::Min(a, b) => {
                let (l, r) = (self.eval(a)?, self.eval(b)?);
                let (l, r) = if self.lld {
                    (self.make_abs(l), self.make_abs(r))
                } else {
                    self.unify(l, r)
                };
                let value = if matches!(e, Expr::Max(..)) {
                    l.value.max(r.value)
                } else {
                    l.value.min(r.value)
                };
                Val {
                    value,
                    base: r.base,
                }
            }
            Expr::Absolute(a) => {
                let v = self.eval(a)?;
                self.make_abs(v)
            }
            Expr::Log2Ceil(a) => {
                let v = self.eval(a)?;
                let v = self.scalar(&v);
                self.plain(match v {
                    0 | 1 => 0,
                    v => u64::from(64 - (v - 1).leading_zeros()),
                })
            }
            Expr::SegmentStart(name, d) if self.lld => match env.segment_start(name) {
                Some(start) => self.number(start),
                None => self.eval(d)?,
            },
            Expr::SegmentStart(name, d) => {
                let d = match env.segment_start(name) {
                    Some(start) => start,
                    None => self.eval(d)?.value,
                };
                self.rel_from_abs(d)
            }
            Expr::DataSegmentEnd(e) => self.eval(e)?,
            Expr::Assert(cond, msg) => {
                let v = self.eval(cond)?;
                if self.scalar(&v) == 0 && env.note_assert(msg) {
                    return Err(msg.clone().into());
                }
                v
            }
            _ => self.leaf(e)?,
        })
    }
}

fn evaluate(
    e: &Expr,
    env: &dyn Env,
    section: Option<&SectionRef>,
) -> Result<(u64, SymbolSection), Error> {
    let mut evaluator = Evaluator {
        env,
        section,
        sane: env.sane_expr(),
        lld: env.lld(),
        from_dot: false,
    };
    let v = evaluator.eval(e)?;
    let value = evaluator.absolute(&v);
    let symbol_section = match (v.base, section) {
        (Base::Section(s), _) => SymbolSection::Section(s),
        (Base::Number, Some(s)) => SymbolSection::Section(s.clone()),
        (Base::Absolute, _) | (Base::Number, None) if evaluator.from_dot => SymbolSection::Dot,
        _ => SymbolSection::Absolute,
    };
    Ok((value, symbol_section))
}

/// Evaluate an expression standing in the body of output section
/// `section` (None outside every section), as an assignment there would
/// see it: the address it yields, and the section ld gives a symbol
/// assigned it.
pub fn eval_in(
    e: &Expr,
    env: &dyn Env,
    section: Option<&str>,
) -> bald_error::Result<(u64, SymbolSection)> {
    eval_in_section(
        e,
        env,
        section.map(|name| env.section_identity(name)).as_ref(),
    )
}

/// Evaluate in a particular output description, including duplicate names.
pub fn eval_in_section(
    e: &Expr,
    env: &dyn Env,
    section: Option<&SectionRef>,
) -> bald_error::Result<(u64, SymbolSection)> {
    evaluate(e, env, section).map_err(|diagnostic| {
        bald_error::categorize(bald_error::ErrorKind::MalformedInput, diagnostic)
    })
}

pub(crate) fn eval_absolute(e: &Expr, env: &dyn Env) -> Result<u64, Error> {
    evaluate(e, env, None).map(|(value, _)| value)
}
