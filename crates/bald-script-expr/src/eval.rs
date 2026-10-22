//! Script values and relocation bases: GNU numbers, absolute addresses, and
//! section offsets follow ldexp.c; LLD arithmetic differences use the dialect flag.

use crate::{BinOp, ConstantKind, Env, Expr, SectionRef};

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
    fn number(&self, value: u64) -> Val {
        let base = if self.section.is_none() && !self.sane {
            Base::Absolute
        } else {
            Base::Number
        };
        Val { value, base }
    }

    fn plain(value: u64) -> Val {
        Val {
            value,
            base: Base::Number,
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

    /// One binary operator, applied the way ld's `fold_binary` does.
    fn binary(&mut self, op: BinOp, l: Val, r: Val) -> Result<Val, Error> {
        let (l, mut r) = self.unify(l, r);
        let same = l.base == r.base;
        let (x, y) = (l.value, r.value);
        let comparison = |v: bool| Val {
            value: v.into(),
            base: Base::Number,
        };
        let value = match op {
            BinOp::Add => x.wrapping_add(y),
            BinOp::Sub => x.wrapping_sub(y),
            BinOp::Mul => x.wrapping_mul(y),
            BinOp::Div | BinOp::Mod if y == 0 => {
                return Err("division by zero in a script expression".into());
            }
            BinOp::Div if self.env.lld() => x / y,
            BinOp::Mod if self.env.lld() => x % y,
            // GNU ld divides as signed numbers.
            BinOp::Div => (x as i64).wrapping_div(y as i64) as u64,
            BinOp::Mod => (x as i64).wrapping_rem(y as i64) as u64,
            BinOp::Shl => x.wrapping_shl(y as u32),
            BinOp::Shr => x.wrapping_shr(y as u32),
            BinOp::And => x & y,
            BinOp::Or => x | y,
            BinOp::Xor => x ^ y,
            // Comparisons are unsigned, and give a plain number.
            BinOp::AndAnd => return Ok(comparison(x != 0 && y != 0)),
            BinOp::OrOr => return Ok(comparison(x != 0 || y != 0)),
            BinOp::Eq => return Ok(comparison(x == y)),
            BinOp::Ne => return Ok(comparison(x != y)),
            BinOp::Lt => return Ok(comparison(x < y)),
            BinOp::Gt => return Ok(comparison(x > y)),
            BinOp::Le => return Ok(comparison(x <= y)),
            BinOp::Ge => return Ok(comparison(x >= y)),
        };
        // Two values of one section combine to a number: the
        // difference of two addresses in it, typically.
        if same {
            r.base = self.number(0).base;
        }
        Ok(Val {
            value,
            base: r.base,
        })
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
                None if env.defers(name) => Self::plain(0),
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
                    .region(name)
                    .ok_or_else(|| format!("ORIGIN({name}): no such memory region"))?
                    .0;
                self.rel_from_abs(origin)
            }
            Expr::Length(name) => Self::plain(
                env.region(name)
                    .ok_or_else(|| format!("LENGTH({name}): no such memory region"))?
                    .1,
            ),
            Expr::SizeOf(name) => Self::plain(env.section(name).map_or(0, |(_, size)| size)),
            Expr::AlignOf(name) => Self::plain(env.section_align(name).unwrap_or(0)),
            Expr::SizeOfHeaders => Self::plain(env.headers_size()),
            Expr::Defined(name) => Self::plain(env.defined(name).into()),
            Expr::Constant(ConstantKind::MaxPageSize) => Self::plain(env.max_page_size()),
            Expr::Constant(ConstantKind::CommonPageSize) => Self::plain(env.common_page_size()),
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
                Val {
                    value: v.value.wrapping_neg(),
                    ..v
                }
            }
            Expr::Not(a) => {
                let v = self.eval(a)?;
                Val {
                    value: !v.value,
                    ..v
                }
            }
            Expr::LogicalNot(a) => {
                let v = self.eval(a)?;
                Val {
                    value: (v.value == 0).into(),
                    ..v
                }
            }
            Expr::Bin(op, a, b) => {
                let (l, r) = (self.eval(a)?, self.eval(b)?);
                self.binary(*op, l, r)?
            }
            Expr::Chain(first, rest) => {
                let mut l = self.eval(first)?;
                for (op, b) in rest {
                    let r = self.eval(b)?;
                    l = self.binary(*op, l, r)?;
                }
                l
            }
            Expr::Cond(c, a, b) => {
                if self.eval(c)?.value != 0 {
                    self.eval(a)?
                } else {
                    self.eval(b)?
                }
            }
            Expr::Align(None, a) => {
                let a = self.eval(a)?.value;
                self.rel_from_abs(align_n(env.dot(), a))
            }
            Expr::Align(Some(v), a) => {
                let (v, a) = (self.eval(v)?, self.eval(a)?);
                let (v, a) = self.unify(v, a);
                Val {
                    value: align_n(v.value, a.value),
                    base: a.base,
                }
            }
            Expr::Max(a, b) | Expr::Min(a, b) => {
                let (l, r) = (self.eval(a)?, self.eval(b)?);
                let (l, r) = self.unify(l, r);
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
            Expr::Log2Ceil(a) => Self::plain(match self.eval(a)?.value {
                0 | 1 => 0,
                v => u64::from(64 - (v - 1).leading_zeros()),
            }),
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
                if v.value == 0 && env.note_assert(msg) {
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
    let constants = crate::ConstEnv {
        lld,
        max_page_size: 0,
        common_page_size: 0,
    };
    crate::eval(&e, &constants).map(Expr::Num)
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
