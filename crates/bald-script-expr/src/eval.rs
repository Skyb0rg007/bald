use crate::Expr;

/// What a caller already knows of a condition's truth.
pub type Conditions<'a> = &'a dyn Fn(&Expr) -> Option<bool>;
use bald_script_env::values::{offset_end, vma};
use bald_script_env::{Env, SectionRef, SymbolOrigin};
use bald_script_operators::{BinOp, ConstantKind, align_n, alignment};
#[derive(Clone, Debug, PartialEq, Eq)]
enum Base {
    Number,
    Absolute,
    ForcedAbsolute(SectionRef),
    ForcedOffset(SectionRef),
    DotSection(SectionRef),
    FutureDot(SectionRef),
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
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum SymbolSection {
    Absolute,
    Dot,
    DotIn(SectionRef),
    Section(SectionRef),
    BodyDot(SectionRef),
    Input(SectionRef),
}
type Error = bald_error::Diagnostic;
fn malformed(diagnostic: Error) -> bald_error_core::Error {
    bald_error::categorize(bald_error_core::ErrorKind::MalformedInput, diagnostic)
}
struct Evaluator<'a> {
    env: &'a dyn Env,
    section: Option<&'a SectionRef>,
    sane: bool,
    lld: bool,
    from_dot: bool,
    data: bool,
    dot_assignment: bool,
    command_line: bool,
    invalid: bool,
    conditions: Option<Conditions<'a>>,
}
#[expect(clippy::wildcard_enum_match_arm)]
impl<'a> Evaluator<'a> {
    fn new(env: &'a dyn Env, section: Option<&'a SectionRef>) -> Self {
        Self {
            env,
            section,
            sane: env.sane_expr(),
            lld: env.lld(),
            from_dot: false,
            data: false,
            dot_assignment: false,
            command_line: false,
            invalid: false,
            conditions: None,
        }
    }
    fn command_line_zero(&self) -> Val {
        let section = SectionRef::Output(0);
        Val { value: 0u64.wrapping_sub(vma(self.env, &section)), base: Base::Section(section) }
    }
    fn absolute(&self, v: &Val) -> u64 {
        if self.lld {
            return v.value;
        }
        match &v.base {
            Base::Number => match self.section {
                Some(section) => v.value.wrapping_add(vma(self.env, section)),
                None => v.value,
            },
            Base::Absolute => v.value,
            Base::Input(s)
            | Base::ForcedInput(s)
            | Base::Section(s)
            | Base::DotSection(s)
            | Base::FutureDot(s)
            | Base::Offset(s)
            | Base::ForcedAbsolute(s)
            | Base::ForcedOffset(s) => v.value.wrapping_add(vma(self.env, s)),
        }
    }
    fn scalar_expr(&mut self, e: &Expr) -> Result<u64, Error> {
        if self.lld && matches!(e, Expr::Dot) {
            if self.data {
                return Err("unable to get location counter value".into());
            }
            self.from_dot = true;
            return Ok(self.env.dot());
        }
        Ok(self.eval(e)?.value)
    }
    fn make_abs(&mut self, v: Val) -> Val {
        self.from_dot = false;
        let value = match &v.base {
            Base::Input(s)
            | Base::ForcedInput(s)
            | Base::Section(s)
            | Base::DotSection(s)
            | Base::FutureDot(s)
            | Base::Offset(s)
            | Base::ForcedAbsolute(s)
            | Base::ForcedOffset(s)
                if !self.lld =>
            {
                v.value.wrapping_add(vma(self.env, s))
            }
            Base::Number
            | Base::Absolute
            | Base::ForcedAbsolute(_)
            | Base::ForcedOffset(_)
            | Base::DotSection(_)
            | Base::FutureDot(_)
            | Base::Offset(_)
            | Base::Section(_)
            | Base::Input(_)
            | Base::ForcedInput(_) => v.value,
        };
        Val { value, base: Base::Absolute }
    }
    #[inline(always)]
    fn rel_from_abs(&mut self, value: u64) -> Val {
        self.from_dot = true;
        if self.lld {
            let (section, offset) =
                self.section.map_or_else(|| self.env.dot_provenance(), |s| (Some(s.clone()), false));
            let value = if offset {
                if value == u64::MAX {
                    section.as_ref().map_or(0, |s| offset_end(self.env, self.section, s))
                } else {
                    value
                }
            } else {
                value
            };
            let base = match section {
                Some(section) if offset => Base::Offset(section),
                Some(section) if self.future_dot(&section, value) => Base::FutureDot(section),
                Some(section) => Base::DotSection(section),
                None => Base::Absolute,
            };
            let value = self.end_offset(value, &base);
            return Val { value, base };
        }
        match self.section {
            Some(section) => {
                Val { value: value.wrapping_sub(vma(self.env, section)), base: Base::Section(section.clone()) }
            }
            None => Val { value, base: Base::Absolute },
        }
    }
    fn end_offset(&mut self, value: u64, base: &Base) -> u64 {
        match base {
            Base::Offset(s) | Base::ForcedOffset(s) if value == u64::MAX => offset_end(self.env, self.section, s),
            // Before an output section is placed, LLD reads `.` against its
            // address-zero placeholder, whose end marker no address reaches.
            Base::DotSection(s) if !self.env.section_ref_processed(s) => value,
            Base::Section(s) | Base::DotSection(s) | Base::ForcedAbsolute(s) => self
                .env
                .section_ref(s)
                .filter(|(address, _)| value == address.wrapping_sub(1))
                .map_or(value, |(address, _)| address.wrapping_add(offset_end(self.env, self.section, s))),
            Base::Input(_) | Base::ForcedInput(_) | Base::Offset(_) | Base::ForcedOffset(_) | Base::FutureDot(_) => {
                value
            }
            Base::Number | Base::Absolute => {
                self.from_dot = false;
                value
            }
        }
    }
    fn future_dot(&self, section: &SectionRef, value: u64) -> bool {
        value == vma(self.env, section).wrapping_sub(1) && !self.env.section_ref_processed(section)
    }
    fn number(&mut self, value: u64) -> Val {
        if self.lld {
            self.from_dot = false;
        }
        let base = if self.lld || (self.section.is_none() && !self.sane) { Base::Absolute } else { Base::Number };
        Val { value, base }
    }
    fn plain(&mut self, value: u64) -> Val {
        if self.lld {
            return self.number(value);
        }
        Val { value, base: Base::Number }
    }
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
                BinOp::AndAnd => l.value == 0,
                BinOp::OrOr => l.value != 0,
                _ => false,
            };
        let r = if skip { self.number(u64::from(op == BinOp::OrOr)) } else { self.eval(rhs)? };
        self.binary(op, l, r)
    }
    fn binary(&mut self, op: BinOp, l: Val, r: Val) -> Result<Val, Error> {
        if !self.lld {
            let (l, mut r) = self.unify(l, r);
            let value = bald_script_operators::eval(op, l.value, r.value, false)?;
            if op.is_comparison() {
                return Ok(Val { value, base: Base::Number });
            }
            if l.base == r.base {
                r.base = self.number(0).base;
            }
            return Ok(Val { value, base: r.base });
        }
        let value = bald_script_operators::eval(op, l.value, r.value, true)?;
        let base = match op {
            BinOp::Add | BinOp::And | BinOp::Or | BinOp::Xor => match (l.base, r.base) {
                (
                    left @ (Base::Section(_)
                    | Base::Input(_)
                    | Base::DotSection(_)
                    | Base::FutureDot(_)
                    | Base::Offset(_)),
                    Base::Section(_) | Base::Input(_) | Base::DotSection(_) | Base::FutureDot(_) | Base::Offset(_),
                ) => {
                    if !self.data {
                        return Err("at least one side of the expression must be absolute".into());
                    }
                    left
                }
                (
                    section @ (Base::Section(_)
                    | Base::Input(_)
                    | Base::DotSection(_)
                    | Base::FutureDot(_)
                    | Base::Offset(_)),
                    _,
                )
                | (
                    _,
                    section @ (Base::Section(_)
                    | Base::Input(_)
                    | Base::DotSection(_)
                    | Base::FutureDot(_)
                    | Base::Offset(_)),
                ) => section,
                (forced @ (Base::ForcedAbsolute(_) | Base::ForcedInput(_) | Base::ForcedOffset(_)), _)
                | (_, forced @ (Base::ForcedAbsolute(_) | Base::ForcedInput(_) | Base::ForcedOffset(_))) => forced,
                _ => Base::Absolute,
            },
            BinOp::Sub => match l.base {
                Base::ForcedAbsolute(s) => Base::Section(s),
                Base::ForcedInput(s) => Base::Input(s),
                Base::ForcedOffset(s) => Base::Offset(s),
                base if !matches!(
                    r.base,
                    Base::Section(_) | Base::Input(_) | Base::DotSection(_) | Base::FutureDot(_) | Base::Offset(_)
                ) =>
                {
                    base
                }
                _ => Base::Absolute,
            },
            _ => Base::Absolute,
        };
        let value = self.end_offset(value, &base);
        Ok(Val { value, base })
    }
    #[inline(never)]
    fn leaf(&mut self, e: &Expr) -> Result<Val, Error> {
        let env = self.env;
        if let Expr::Addr(name) | Expr::LoadAddr(name) | Expr::SizeOf(name) | Expr::AlignOf(name) = e
            && !env.section_exists(name)
            && !(name == "NEXT_SECTION" && matches!(e, Expr::AlignOf(_) | Expr::SizeOf(_)))
        {
            if matches!(e, Expr::SizeOf(_)) && env.lld() && name != "NEXT_SECTION" {
                return Ok(self.number(0));
            }
            return Err(
                format!("undefined section `{name}' referenced in expression: no output section of that name").into()
            );
        }
        if self.dot_assignment
            && !self.lld
            && let Expr::Addr(name) | Expr::LoadAddr(name) = e
            && (!env.section_vma_processed(name) || self.section == Some(&env.section_identity(name)))
        {
            return Err("invalid assignment to location counter".into());
        }
        Ok(match e {
            Expr::Num(n) => self.number(*n),
            Expr::CommandLine(expression) => {
                let prior = (self.sane, self.command_line);
                self.sane = true;
                self.command_line = true;
                let value = self.eval(expression)?;
                (self.sane, self.command_line) = prior;
                value
            }
            Expr::Dot if self.command_line => self.command_line_zero(),
            Expr::Dot => {
                if self.lld && self.data {
                    return Err("unable to get location counter value".into());
                }
                self.rel_from_abs(env.dot())
            }
            Expr::Sym(name) => match env.symbol(name) {
                Some(value) => match if self.lld {
                    env.symbol_provenance(name)
                } else if (self.dot_assignment || self.sane && self.section.is_none())
                    && !self.command_line
                    && !env.defined(name)
                {
                    // GNU's forward scalar keeps the value supplied by the
                    // preceding pass, without that later definition's section.
                    (None, SymbolOrigin::Ordinary)
                } else {
                    (env.symbol_section(name), SymbolOrigin::Ordinary)
                } {
                    (Some(section), origin) => Val {
                        value: if origin == SymbolOrigin::Offset {
                            if value == u64::MAX { offset_end(self.env, self.section, &section) } else { value }
                        } else if self.lld {
                            value
                        } else {
                            value.wrapping_sub(vma(self.env, &section))
                        },
                        base: match origin {
                            SymbolOrigin::Ordinary => Base::Section(section),
                            SymbolOrigin::Input => Base::Input(section),
                            SymbolOrigin::Dot if self.future_dot(&section, value) => Base::FutureDot(section),
                            SymbolOrigin::Dot => Base::DotSection(section),
                            SymbolOrigin::Offset => Base::Offset(section),
                        },
                    },
                    (None, _) => self.number(value),
                },
                None if env.defers(name) => self.plain(0),
                None => {
                    return Err(bald_error::Diagnostic::new(
                        bald_error_core::ErrorKind::SymbolResolution,
                        format!("undefined symbol `{name}` in a script expression"),
                    ));
                }
            },
            Expr::Addr(name) => {
                if env.section(name).is_none() {
                    return Err(format!("ADDR({name}): no such output section (yet)").into());
                }
                let section = env.section_identity(name);
                Val { value: if self.lld { vma(self.env, &section) } else { 0 }, base: Base::Section(section) }
            }
            Expr::LoadAddr(name) => {
                if self.lld || env.section_has_at(name) {
                    self.from_dot = false;
                }
                Val {
                    value: env
                        .section_lma(name, self.section)
                        .ok_or_else(|| format!("LOADADDR({name}): no such output section (yet)"))?,
                    base: Base::Absolute,
                }
            }
            Expr::Origin(name) => {
                let origin = env
                    .region_origin(name.as_bytes())
                    .ok_or_else(|| format!("ORIGIN({name}): no such memory region"))?;
                if self.lld { self.number(origin) } else { self.rel_from_abs(origin) }
            }
            Expr::Length(name) => self.plain(
                env.region_length(name.as_bytes()).ok_or_else(|| format!("LENGTH({name}): no such memory region"))?,
            ),
            Expr::SizeOf(name) => {
                let size = match self.section {
                    Some(section) if self.lld && *section == env.section_identity(name) => {
                        env.dot().saturating_sub(vma(self.env, section))
                    }
                    _ => env.section(name).map_or(0, |(_, size)| size),
                };
                self.plain(size)
            }
            Expr::AlignOf(name) => self.plain(env.section_align(name).unwrap_or(0)),
            Expr::SizeOfHeaders => {
                env.note_headers_read();
                self.plain(env.headers_size())
            }
            Expr::Defined(name) => self.plain(env.defined(name).into()),
            Expr::Constant(ConstantKind::MaxPageSize) => self.plain(env.max_page_size()),
            Expr::Constant(ConstantKind::CommonPageSize) => self.plain(env.common_page_size()),
            Expr::DataSegmentAlign(..) | Expr::DataSegmentRelroEnd(..) => {
                Val { value: crate::eval_segment(e, env)?, base: Base::Absolute }
            }
            _ => unreachable!("not a leaf: {e:?}"),
        })
    }
    fn eval(&mut self, e: &Expr) -> Result<Val, Error> {
        self.eval_pending(e, false)
    }
    fn eval_pending(&mut self, e: &Expr, discard_alignment: bool) -> Result<Val, Error> {
        let env = self.env;
        if !self.lld
            && self.section.is_some()
            && matches!(e, Expr::DataSegmentAlign(..) | Expr::DataSegmentRelroEnd(..) | Expr::DataSegmentEnd(..))
        {
            match e {
                Expr::DataSegmentAlign(a, b) | Expr::DataSegmentRelroEnd(a, b) => {
                    self.eval(a)?;
                    self.eval(b)?;
                }
                Expr::DataSegmentEnd(a) => {
                    self.eval(a)?;
                }
                _ => unreachable!(),
            }
            self.invalid = true;
            return Ok(self.number(0));
        }
        Ok(match e {
            Expr::Neg(a) => {
                let v = self.eval(a)?;
                let v = if self.lld { self.make_abs(v) } else { v };
                Val { value: v.value.wrapping_neg(), ..v }
            }
            Expr::Not(a) => {
                let v = self.eval(a)?;
                let v = if self.lld { self.make_abs(v) } else { v };
                Val { value: !v.value, ..v }
            }
            Expr::LogicalNot(a) => {
                let v = self.eval(a)?;
                let v = if self.lld { self.make_abs(v) } else { v };
                Val { value: (v.value == 0).into(), ..v }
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
                let condition = match self.conditions.and_then(|known| known(c)) {
                    Some(value) => value,
                    None => self.scalar_expr(c)? != 0,
                };
                self.eval_pending(if condition { a } else { b }, discard_alignment)?
            }
            Expr::Align(None, a) if self.command_line => {
                self.eval(a)?;
                self.command_line_zero()
            }
            Expr::Align(None, a) => {
                let a = self.eval(a)?;
                let value = align_n(env.align_dot(), alignment(a.value, self.lld)?);
                if self.lld { self.number(value) } else { self.rel_from_abs(value) }
            }
            Expr::Align(Some(v), a) => {
                let (v, a) = (self.eval_pending(v, self.lld)?, self.eval(a)?);
                if self.lld {
                    let align = alignment(a.value, true)?;
                    let value = if discard_alignment { v.value } else { align_n(v.value, align) };
                    let value = if discard_alignment { value } else { self.end_offset(value, &v.base) };
                    Val { value, base: v.base }
                } else {
                    let (v, a) = self.unify(v, a);
                    Val { value: align_n(v.value, a.value), base: a.base }
                }
            }
            Expr::Max(a, b) | Expr::Min(a, b) => {
                let (l, r) = (self.eval(a)?, self.eval(b)?);
                let (l, r) = if self.lld { (self.make_abs(l), self.make_abs(r)) } else { self.unify(l, r) };
                let value = if matches!(e, Expr::Max(..)) { l.value.max(r.value) } else { l.value.min(r.value) };
                Val { value, base: r.base }
            }
            Expr::Absolute(a) => {
                let v = self.eval_pending(a, self.lld && discard_alignment)?;
                if self.lld {
                    self.from_dot = false;
                    Val {
                        value: v.value,
                        base: match v.base {
                            Base::Offset(s) | Base::ForcedOffset(s) => Base::ForcedOffset(s),
                            Base::Input(s) | Base::ForcedInput(s) => Base::ForcedInput(s),
                            Base::Section(s) | Base::DotSection(s) | Base::ForcedAbsolute(s) => Base::ForcedAbsolute(s),
                            Base::Number | Base::Absolute | Base::FutureDot(_) => Base::Absolute,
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
            Expr::SegmentStart(_, d) if self.lld => self.eval(d)?,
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
                        bald_error_core::ErrorKind::MalformedInput,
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
fn evaluate(e: &Expr, env: &dyn Env, section: Option<&SectionRef>) -> Result<(u64, SymbolSection), Error> {
    evaluate_with(e, env, section, false)
}
fn evaluate_with(
    e: &Expr,
    env: &dyn Env,
    section: Option<&SectionRef>,
    dot: bool,
) -> Result<(u64, SymbolSection), Error> {
    let mut evaluator = Evaluator::new(env, section);
    evaluator.dot_assignment = dot;
    let v = evaluator.eval(e)?;
    if evaluator.invalid {
        let Some(name) = env.assignment_name() else {
            return Ok((0, SymbolSection::Absolute));
        };
        return Ok((
            env.symbol(name).unwrap_or(0),
            env.symbol_section(name).map_or(SymbolSection::Absolute, SymbolSection::Section),
        ));
    }
    let value = evaluator.absolute(&v);
    let symbol_section = match (v.base, section) {
        (Base::DotSection(s) | Base::FutureDot(s), _) => SymbolSection::BodyDot(s),
        (Base::Offset(s), _) => SymbolSection::DotIn(s),
        (Base::Section(s), _) => SymbolSection::Section(s),
        (Base::Input(s), _) => SymbolSection::Input(s),
        (Base::Number, Some(s)) => SymbolSection::Section(s.clone()),
        (Base::Absolute, _) | (Base::Number, None) if evaluator.from_dot => SymbolSection::Dot,
        _ => SymbolSection::Absolute,
    };
    Ok((value, symbol_section))
}
pub fn eval_in(e: &Expr, env: &dyn Env, section: Option<&str>) -> bald_error_core::Result<(u64, SymbolSection)> {
    eval_in_section(e, env, section.map(|name| env.section_identity(name.as_bytes())).as_ref())
}
pub fn eval_in_section(
    e: &Expr,
    env: &dyn Env,
    section: Option<&SectionRef>,
) -> bald_error_core::Result<(u64, SymbolSection)> {
    evaluate(e, env, section).map_err(malformed)
}
/// GNU LOADADDR makes its AT result absolute in the caller's scope;
/// arithmetic that already produced a plain number receives no VMA.
pub fn eval_load_query(
    e: &Expr,
    env: &dyn Env,
    scope: Option<&SectionRef>,
    known: Option<Conditions<'_>>,
    truth: bool,
) -> bald_error_core::Result<u64> {
    let mut evaluator = Evaluator::new(env, scope);
    evaluator.conditions = known;
    if truth {
        return evaluator.scalar_expr(e).map(|value| u64::from(value != 0)).map_err(malformed);
    }
    let value = evaluator.eval(e).map_err(malformed)?;
    Ok(evaluator.make_abs(value).value)
}
pub(crate) fn eval_absolute(e: &Expr, env: &dyn Env) -> Result<u64, Error> {
    let mut evaluator = Evaluator::new(env, None);
    let v = evaluator.eval(e)?;
    Ok(evaluator.absolute(&v))
}
pub fn eval_data(e: &Expr, env: &dyn Env) -> bald_error_core::Result<u64> {
    let mut evaluator = Evaluator::new(env, None);
    evaluator.data = true;
    let v = evaluator.eval(e).map_err(malformed)?;
    Ok(evaluator.absolute(&v))
}
pub fn eval_dot(
    e: &Expr,
    env: &dyn Env,
    section: Option<&SectionRef>,
) -> bald_error_core::Result<(u64, SymbolSection)> {
    evaluate_with(e, env, section, true).map_err(malformed)
}
