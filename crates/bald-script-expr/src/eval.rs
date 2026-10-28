//! Typed GNU ldexp.c values and LLD relocation-base arithmetic.
use crate::Expr;
use bald_script_env::{Env, SectionRef, SymbolOrigin};
use bald_script_operators::{BinOp, ConstantKind, align_n};
/// What a value is relative to.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Base {
    Number,
    Absolute,
    ForcedAbsolute(SectionRef),
    ForcedOffset(SectionRef),
    DotSection(SectionRef),
    Offset(SectionRef),
    Section(SectionRef),
    Input(SectionRef),
    ForcedInput(SectionRef),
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
    /// Absolute until ld resolves the section around `.` (then `DotIn`).
    Dot,
    DotIn(SectionRef),
    /// Relative to this output section.
    Section(SectionRef),
    /// Section-body dot origin, exempt from LLD cross-reference restrictions.
    BodyDot(SectionRef),
    /// An input-defined base: offset -1 remains ordinary address arithmetic.
    Input(SectionRef),
}
type Error = bald_error::Diagnostic;
struct Evaluator<'a> {
    env: &'a dyn Env,
    section: Option<&'a SectionRef>,
    sane: bool,
    lld: bool,
    /// The value came from `.`-like operands (ld's `rel_from_abs`).
    from_dot: bool,
}
impl<'a> Evaluator<'a> {
    fn new(env: &'a dyn Env, section: Option<&'a SectionRef>) -> Self {
        Self {
            env,
            section,
            sane: env.sane_expr(),
            lld: env.lld(),
            from_dot: false,
        }
    }
    fn vma(&self, section: &SectionRef) -> u64 {
        self.env.section_ref(section).map_or(0, |(addr, _)| addr)
    }
    fn offset_end(&self, section: &SectionRef) -> u64 {
        let (address, size) = self.env.section_ref(section).unwrap_or((0, 0));
        if self.section == Some(section) {
            return self.env.dot().wrapping_sub(address);
        }
        let (current, offset) = self.env.dot_provenance();
        if offset && current.as_ref() == Some(section) {
            0
        } else {
            size
        }
    }

    fn absolute(&self, v: &Val) -> u64 {
        if self.lld {
            return v.value;
        }
        match &v.base {
            Base::Number => match self.section {
                Some(section) => v.value.wrapping_add(self.vma(section)),
                None => v.value,
            },
            Base::Absolute => v.value,
            Base::Input(s)
            | Base::ForcedInput(s)
            | Base::Section(s)
            | Base::DotSection(s)
            | Base::Offset(s)
            | Base::ForcedAbsolute(s)
            | Base::ForcedOffset(s) => v.value.wrapping_add(self.vma(s)),
        }
    }
    fn scalar_expr(&mut self, e: &Expr) -> Result<u64, Error> {
        if self.lld && matches!(e, Expr::Dot) {
            self.from_dot = true;
            return Ok(self.env.dot());
        }
        Ok(self.eval(e)?.value)
    }
    fn alignment(&self, v: &Val) -> Result<u64, Error> {
        let value = v.value;
        if self.lld && value != 0 && !value.is_power_of_two() {
            return Err("alignment must be power of 2".into());
        }
        Ok(value)
    }
    fn make_abs(&mut self, v: Val) -> Val {
        self.from_dot = false;
        let value = match &v.base {
            Base::Input(s)
            | Base::ForcedInput(s)
            | Base::Section(s)
            | Base::DotSection(s)
            | Base::Offset(s)
            | Base::ForcedAbsolute(s)
            | Base::ForcedOffset(s)
                if !self.lld =>
            {
                v.value.wrapping_add(self.vma(s))
            }
            Base::Number
            | Base::Absolute
            | Base::ForcedAbsolute(_)
            | Base::ForcedOffset(_)
            | Base::DotSection(_)
            | Base::Offset(_)
            | Base::Section(_)
            | Base::Input(_)
            | Base::ForcedInput(_) => v.value,
        };
        Val {
            value,
            base: Base::Absolute,
        }
    }
    /// An absolute address read as an offset into the current section.
    #[inline(always)]
    fn rel_from_abs(&mut self, value: u64) -> Val {
        self.from_dot = true;
        if self.lld {
            let (section, offset) = self
                .section
                .map_or_else(|| self.env.dot_provenance(), |s| (Some(s.clone()), false));
            let value = if offset {
                if value == u64::MAX {
                    section.as_ref().map_or(0, |s| self.offset_end(s))
                } else {
                    value
                }
            } else {
                value
            };
            let base = match section {
                Some(section) if offset => Base::Offset(section),
                Some(section) => Base::DotSection(section),
                None => Base::Absolute,
            };
            return Val { value, base };
        }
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
            return self.number(value);
        }
        Val {
            value,
            base: Base::Number,
        }
    }
    /// GNU fold_binary: unify bases, moving a plain number's adopted base right.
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
    #[expect(clippy::wildcard_enum_match_arm)]
    fn binary_right(&mut self, op: BinOp, l: Val, rhs: &Expr) -> Result<Val, Error> {
        let skip = self.lld
            && match op {
                BinOp::AndAnd => l.value == 0,
                BinOp::OrOr => l.value != 0,
                _ => false,
            };
        let r = if skip {
            self.number(u64::from(op == BinOp::OrOr))
        } else {
            self.eval(rhs)?
        };
        self.binary(op, l, r)
    }
    #[expect(clippy::wildcard_enum_match_arm)]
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
        let value = bald_script_operators::eval(op, l.value, r.value, true)?;
        let base = match op {
            BinOp::Add | BinOp::And | BinOp::Or | BinOp::Xor => match (l.base, r.base) {
                (
                    Base::Section(_) | Base::Input(_) | Base::DotSection(_) | Base::Offset(_),
                    Base::Section(_) | Base::Input(_) | Base::DotSection(_) | Base::Offset(_),
                ) => {
                    return Err("at least one side of the expression must be absolute".into());
                }
                (
                    section @ (Base::Section(_)
                    | Base::Input(_)
                    | Base::DotSection(_)
                    | Base::Offset(_)),
                    _,
                )
                | (
                    _,
                    section @ (Base::Section(_)
                    | Base::Input(_)
                    | Base::DotSection(_)
                    | Base::Offset(_)),
                ) => section,
                (
                    forced @ (Base::ForcedAbsolute(_)
                    | Base::ForcedInput(_)
                    | Base::ForcedOffset(_)),
                    _,
                )
                | (
                    _,
                    forced @ (Base::ForcedAbsolute(_)
                    | Base::ForcedInput(_)
                    | Base::ForcedOffset(_)),
                ) => forced,
                _ => Base::Absolute,
            },
            BinOp::Sub => match l.base {
                Base::ForcedAbsolute(s) => Base::Section(s),
                Base::ForcedInput(s) => Base::Input(s),
                Base::ForcedOffset(s) => Base::Offset(s),
                base if !matches!(
                    r.base,
                    Base::Section(_) | Base::Input(_) | Base::DotSection(_) | Base::Offset(_)
                ) =>
                {
                    base
                }
                _ => Base::Absolute,
            },
            _ => Base::Absolute,
        };
        let value = match &base {
            Base::Offset(s) | Base::ForcedOffset(s) => {
                if value == u64::MAX {
                    self.offset_end(s)
                } else {
                    value
                }
            }
            // LLD's section offset -1 is the section's end; this value is
            // an address, so -1 is the address below the section's start.
            Base::Section(s) | Base::DotSection(s) | Base::ForcedAbsolute(s) => {
                match self.env.section_ref(s) {
                    Some((address, _)) if value == address.wrapping_sub(1) => {
                        address.wrapping_add(self.offset_end(s))
                    }
                    _ => value,
                }
            }
            Base::Input(_) | Base::ForcedInput(_) => value,
            Base::Number | Base::Absolute => {
                self.from_dot = false;
                value
            }
        };
        Ok(Val { value, base })
    }
    #[inline(never)]
    #[expect(clippy::wildcard_enum_match_arm)]
    fn leaf(&mut self, e: &Expr) -> Result<Val, Error> {
        let env = self.env;
        if let Expr::Addr(name) | Expr::LoadAddr(name) | Expr::SizeOf(name) | Expr::AlignOf(name) =
            e
            && !env.section_exists(name)
            && !(name == "NEXT_SECTION"
                && !env.lld()
                && matches!(e, Expr::AlignOf(_) | Expr::SizeOf(_)))
        {
            if matches!(e, Expr::SizeOf(_)) && env.lld() && name != "NEXT_SECTION" {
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
                Some(value) => match if self.lld {
                    env.symbol_provenance(name)
                } else {
                    (env.symbol_section(name), SymbolOrigin::Ordinary)
                } {
                    (Some(section), origin) => Val {
                        value: if origin == SymbolOrigin::Offset {
                            if value == u64::MAX {
                                self.offset_end(&section)
                            } else {
                                value
                            }
                        } else if self.lld {
                            value
                        } else {
                            value.wrapping_sub(self.vma(&section))
                        },
                        base: match origin {
                            SymbolOrigin::Ordinary => Base::Section(section),
                            SymbolOrigin::Input => Base::Input(section),
                            SymbolOrigin::Dot => Base::DotSection(section),
                            SymbolOrigin::Offset => Base::Offset(section),
                        },
                    },
                    (None, _) => self.number(value),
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
                let section = env.section_identity(name);
                Val {
                    value: if self.lld { self.vma(&section) } else { 0 },
                    base: Base::Section(section),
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
                    .region_origin(name.as_bytes())
                    .ok_or_else(|| format!("ORIGIN({name}): no such memory region"))?;
                if self.lld {
                    self.number(origin)
                } else {
                    self.rel_from_abs(origin)
                }
            }
            Expr::Length(name) => self.plain(
                env.region_length(name.as_bytes())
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

    #[expect(clippy::wildcard_enum_match_arm)]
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
                let condition = self.scalar_expr(c)? != 0;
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
                    let value = align_n(v.value, self.alignment(&a)?);
                    Val {
                        value,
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
                let v = if matches!(a.as_ref(), Expr::Dot) {
                    self.rel_from_abs(env.dot())
                } else {
                    self.eval(a)?
                };
                if self.lld {
                    self.from_dot = false;
                    Val {
                        value: v.value,
                        base: match v.base {
                            Base::Offset(s) | Base::ForcedOffset(s) => Base::ForcedOffset(s),
                            Base::Input(s) | Base::ForcedInput(s) => Base::ForcedInput(s),
                            Base::Section(s) | Base::DotSection(s) | Base::ForcedAbsolute(s) => {
                                Base::ForcedAbsolute(s)
                            }
                            Base::Number | Base::Absolute => Base::Absolute,
                        },
                    }
                } else {
                    self.make_abs(v)
                }
            }
            Expr::Log2Ceil(a) => {
                let v = self.scalar_expr(a)?;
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
            Expr::DataSegmentEnd(_) if self.lld => self.number(env.dot()),
            Expr::DataSegmentEnd(e) => {
                let mut v = self.eval(e)?;
                if self.section.is_some() {
                    v = self.make_abs(v);
                    v.value = 0;
                }
                v
            }
            Expr::Assert(cond, msg) => {
                let v = self.eval(cond)?;
                if v.value == 0 && env.note_assert(msg) {
                    return Err(bald_error::message_bytes(
                        bald_error::ErrorKind::MalformedInput,
                        "",
                        msg.as_bytes(),
                    )
                    .into());
                }
                if self.lld { self.number(env.dot()) } else { v }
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
    let mut evaluator = Evaluator::new(env, section);
    let v = evaluator.eval(e)?;
    let value = evaluator.absolute(&v);
    let symbol_section = match (v.base, section) {
        (Base::DotSection(s), _) => SymbolSection::BodyDot(s),
        (Base::Offset(s), _) => SymbolSection::DotIn(s),
        (Base::Section(s), _) => SymbolSection::Section(s),
        (Base::Input(s), _) => SymbolSection::Input(s),
        (Base::Number, Some(s)) => SymbolSection::Section(s.clone()),
        (Base::Absolute, _) | (Base::Number, None) if evaluator.from_dot => SymbolSection::Dot,
        _ => SymbolSection::Absolute,
    };
    Ok((value, symbol_section))
}

/// Evaluate an assignment's value and relocation base (`None` outside bodies).
pub fn eval_in(
    e: &Expr,
    env: &dyn Env,
    section: Option<&str>,
) -> bald_error::Result<(u64, SymbolSection)> {
    eval_in_section(
        e,
        env,
        section
            .map(|name| env.section_identity(name.as_bytes()))
            .as_ref(),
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
    let mut evaluator = Evaluator::new(env, None);
    let v = evaluator.eval(e)?;
    Ok(evaluator.absolute(&v))
}
