/// An expression in a script — addresses, sizes, symbol values.
#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
    Num(u64),
    /// `.`, the location counter.
    Dot,
    Sym(String),
    Neg(Box<Expr>),
    Not(Box<Expr>),
    LogicalNot(Box<Expr>),
    Bin(BinOp, Box<Expr>, Box<Expr>),
    Cond(Box<Expr>, Box<Expr>, Box<Expr>),
    /// `ALIGN(align)` (against `.`) or `ALIGN(value, align)`.
    Align(Option<Box<Expr>>, Box<Expr>),
    /// `ADDR(section)`.
    Addr(String),
    /// `LOADADDR(section)`: where the section is *loaded*, which differs
    /// from where it runs when the script gives it an `AT` address.
    LoadAddr(String),
    /// `ORIGIN(region)` / `LENGTH(region)`.
    Origin(String),
    Length(String),
    /// `SIZEOF(section)`.
    SizeOf(String),
    /// `ALIGNOF(section)`.
    AlignOf(String),
    /// `SIZEOF_HEADERS` — ELF header plus program headers.
    SizeOfHeaders,
    /// `DEFINED(symbol)`.
    Defined(String),
    /// `CONSTANT(MAXPAGESIZE | COMMONPAGESIZE)`.
    Constant(ConstantKind),
    Max(Box<Expr>, Box<Expr>),
    Min(Box<Expr>, Box<Expr>),
    /// `ABSOLUTE(expr)`. Every value this evaluator produces is already
    /// absolute, so it only guards the expression from relocation.
    Absolute(Box<Expr>),
    /// `SEGMENT_START("name", default)`: the default, since bald has no
    /// `-Tname=` segment overrides beyond the ones layout applies itself.
    SegmentStart(Box<Expr>),
    /// `ASSERT(cond, "message")` used as an expression; evaluates to the
    /// condition, failing the link when it is zero.
    Assert(Box<Expr>, String),
    /// `DATA_SEGMENT_ALIGN(maxpagesize, commonpagesize)`: start the data
    /// segment on a fresh page while keeping its file offset where it was —
    /// the idiom every script derived from ld's own uses.
    DataSegmentAlign(Box<Expr>, Box<Expr>),
    /// `DATA_SEGMENT_RELRO_END(offset, exp)`: where the read-only-after-
    /// relocation region ends. Rounds up to a page and records the mark.
    DataSegmentRelroEnd(Box<Expr>, Box<Expr>),
    /// `DATA_SEGMENT_END(exp)`.
    DataSegmentEnd(Box<Expr>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConstantKind {
    MaxPageSize,
    CommonPageSize,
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

/// What an evaluator needs to answer about the link in progress.
pub trait Env {
    /// The location counter's current value.
    fn dot(&self) -> u64;
    /// A symbol's value, if it has one yet.
    fn symbol(&self, name: &str) -> Option<u64>;
    /// An output section's address and size, if it has been placed.
    fn section(&self, name: &str) -> Option<(u64, u64)>;
    /// An output section's load address, if it has been placed.
    fn section_lma(&self, name: &str) -> Option<u64> {
        self.section(name).map(|(addr, _)| addr)
    }
    /// A memory region's origin and length.
    fn region(&self, _name: &str) -> Option<(u64, u64)> {
        None
    }
    /// Record where `DATA_SEGMENT_RELRO_END` put the end of the RELRO
    /// region. Evaluation is otherwise pure; this one command exists to tell
    /// the linker something.
    /// `raw` is where the region's contents end, `rounded` where the region
    /// does after the page round-up. The distinction matters: feeding the
    /// rounded length back into `DATA_SEGMENT_ALIGN` would preserve the very
    /// padding the alignment exists to remove.
    fn note_relro_end(&self, _raw: u64, _rounded: u64) {}
    /// Record where `DATA_SEGMENT_ALIGN` started the data segment.
    fn note_data_segment(&self, _addr: u64) {}
    /// How long the RELRO region turned out to be on the previous pass.
    /// With it, `DATA_SEGMENT_ALIGN` can start the data segment so the
    /// region ends exactly on a page boundary, which is the whole point of
    /// the command and what saves the padding ld's output does not have.
    fn relro_len(&self) -> Option<u64> {
        None
    }
    /// A false `ASSERT`. Returning true (the default) makes it the error it
    /// reads as; a caller that is still iterating towards final addresses
    /// records the message instead and answers false.
    fn note_assert(&self, _msg: &str) -> bool {
        true
    }
    /// Whether a name the script itself assigns LATER may read as zero for
    /// now.
    ///
    /// A script may use a symbol above the assignment that defines it — the
    /// kernel's `setup.ld` computes `pecompat_fsize` from a `setup_size`
    /// defined three descriptions further down — and ld resolves that, since
    /// it finishes the whole script before anyone reads a value. bald walks
    /// the script to a fixed point instead, so an early pass answers zero
    /// and a later one sees the real value. Only for names the script does
    /// assign somewhere: a misspelling has to stay an error rather than
    /// quietly becoming zero.
    fn defers(&self, _name: &str) -> bool {
        false
    }
    /// `SIZEOF_HEADERS`.
    fn headers_size(&self) -> u64;
    fn max_page_size(&self) -> u64;
    fn common_page_size(&self) -> u64;
    /// An output section's alignment, if it has been placed.
    fn section_align(&self, name: &str) -> Option<u64> {
        self.section(name).map(|_| 1)
    }
}

use bald_arithmetic::wrapping_align_up_pow2 as align_up;

/// Evaluate an expression. Errors name the script construct that failed, not
/// the arithmetic: a script author needs to know *which* symbol was undefined.
pub fn eval(e: &Expr, env: &dyn Env) -> bald_error::Result<u64> {
    eval_inner(e, env).map_err(|diagnostic| {
        bald_error::categorize(bald_error::ErrorKind::MalformedInput, diagnostic)
    })
}

fn eval_inner(e: &Expr, env: &dyn Env) -> Result<u64, bald_error::Diagnostic> {
    Ok(match e {
        Expr::Num(n) => *n,
        Expr::Dot => env.dot(),
        Expr::Sym(name) => env
            .symbol(name)
            .or_else(|| env.defers(name).then_some(0))
            .ok_or_else(|| format!("undefined symbol `{name}` in a script expression"))?,
        Expr::Neg(a) => (eval_inner(a, env)? as i64).wrapping_neg() as u64,
        Expr::Not(a) => !eval_inner(a, env)?,
        Expr::LogicalNot(a) => (eval_inner(a, env)? == 0) as u64,
        Expr::Bin(op, a, b) => {
            let (a, b) = (eval_inner(a, env)?, eval_inner(b, env)?);
            match op {
                BinOp::Add => a.wrapping_add(b),
                BinOp::Sub => a.wrapping_sub(b),
                BinOp::Mul => a.wrapping_mul(b),
                BinOp::Div => {
                    if b == 0 {
                        return Err("division by zero in a script expression".into());
                    }
                    a / b
                }
                BinOp::Mod => {
                    if b == 0 {
                        return Err("modulo by zero in a script expression".into());
                    }
                    a % b
                }
                BinOp::Shl => a.wrapping_shl(b as u32),
                BinOp::Shr => a.wrapping_shr(b as u32),
                BinOp::And => a & b,
                BinOp::Or => a | b,
                BinOp::Xor => a ^ b,
                BinOp::AndAnd => (a != 0 && b != 0) as u64,
                BinOp::OrOr => (a != 0 || b != 0) as u64,
                BinOp::Eq => (a == b) as u64,
                BinOp::Ne => (a != b) as u64,
                BinOp::Lt => ((a as i64) < b as i64) as u64,
                BinOp::Gt => (a as i64 > b as i64) as u64,
                BinOp::Le => (a as i64 <= b as i64) as u64,
                BinOp::Ge => (a as i64 >= b as i64) as u64,
            }
        }
        Expr::Cond(c, a, b) => {
            if eval_inner(c, env)? != 0 {
                eval_inner(a, env)?
            } else {
                eval_inner(b, env)?
            }
        }
        Expr::Align(value, align) => {
            let a = eval_inner(align, env)?;
            let v = match value {
                Some(v) => eval_inner(v, env)?,
                None => env.dot(),
            };
            if a == 0 {
                return Ok(v);
            }
            if !a.is_power_of_two() {
                return Err(format!("ALIGN({a}): alignment is not a power of two").into());
            }
            align_up(v, a)
        }
        Expr::Addr(name) => {
            env.section(name)
                .ok_or_else(|| format!("ADDR({name}): no such output section (yet)"))?
                .0
        }
        Expr::LoadAddr(name) => env
            .section_lma(name)
            .ok_or_else(|| format!("LOADADDR({name}): no such output section (yet)"))?,
        Expr::Origin(name) => {
            env.region(name)
                .ok_or_else(|| format!("ORIGIN({name}): no such memory region"))?
                .0
        }
        Expr::Length(name) => {
            env.region(name)
                .ok_or_else(|| format!("LENGTH({name}): no such memory region"))?
                .1
        }
        Expr::SizeOf(name) => env.section(name).map(|(_, size)| size).unwrap_or(0),
        Expr::AlignOf(name) => env.section_align(name).unwrap_or(0),
        Expr::SizeOfHeaders => env.headers_size(),
        Expr::Defined(name) => env.symbol(name).is_some() as u64,
        Expr::Constant(ConstantKind::MaxPageSize) => env.max_page_size(),
        Expr::Constant(ConstantKind::CommonPageSize) => env.common_page_size(),
        Expr::Max(a, b) => eval_inner(a, env)?.max(eval_inner(b, env)?),
        Expr::Min(a, b) => eval_inner(a, env)?.min(eval_inner(b, env)?),
        Expr::Absolute(a) => eval_inner(a, env)?,
        Expr::SegmentStart(d) => eval_inner(d, env)?,
        Expr::DataSegmentAlign(max, common) => {
            let max = eval_inner(max, env)?.max(1);
            let common = eval_inner(common, env)?.max(1);
            let dot = env.dot();
            let base = match env.relro_len() {
                // The region's length is known from the last pass: start the
                // data segment on a fresh page, then push it just far enough
                // that the region ends flush against a page boundary.
                Some(len) => {
                    let start = align_up(dot, max);
                    start + (common - (start.wrapping_add(len) & (common - 1))) % common
                }
                // Nothing known yet: ld's plain form keeps the page offset,
                // so the file offset does not move.
                None => align_up(dot, max) + (dot & (max - 1)),
            };
            env.note_data_segment(base);
            base
        }
        Expr::DataSegmentRelroEnd(off, exp) => {
            let raw = eval_inner(exp, env)?.wrapping_add(eval_inner(off, env)?);
            let end = align_up(raw, env.common_page_size().max(1));
            env.note_relro_end(raw, end);
            end
        }
        Expr::DataSegmentEnd(e) => eval_inner(e, env)?,
        Expr::Assert(cond, msg) => {
            let v = eval_inner(cond, env)?;
            if v == 0 {
                // A layout that iterates to a fixed point asks about
                // addresses it has not settled yet, and an ASSERT is only
                // meaningful about the final ones — the kernel's SRSO alias
                // check is false on every pass but the last. `note_assert`
                // lets such a caller collect the failure and decide; the
                // default is to fail here and now.
                if env.note_assert(msg) {
                    return Err(msg.clone().into());
                }
                return Ok(0);
            }
            v
        }
    })
}

impl Expr {
    /// Does this expression contain a `DATA_SEGMENT_RELRO_END`?
    pub fn marks_relro_end(&self) -> bool {
        match self {
            Expr::DataSegmentRelroEnd(..) => true,
            Expr::Neg(a)
            | Expr::Not(a)
            | Expr::LogicalNot(a)
            | Expr::Absolute(a)
            | Expr::SegmentStart(a)
            | Expr::Assert(a, _)
            | Expr::DataSegmentEnd(a) => a.marks_relro_end(),
            Expr::Bin(_, a, b)
            | Expr::Max(a, b)
            | Expr::Min(a, b)
            | Expr::DataSegmentAlign(a, b) => a.marks_relro_end() || b.marks_relro_end(),
            Expr::Cond(c, a, b) => {
                c.marks_relro_end() || a.marks_relro_end() || b.marks_relro_end()
            }
            Expr::Align(v, a) => {
                v.as_ref().is_some_and(|v| v.marks_relro_end()) || a.marks_relro_end()
            }
            _ => false,
        }
    }

    /// Does this expression contain an `ABSOLUTE(...)`? A symbol assigned
    /// one is absolute, whatever its value happens to fall inside — that is
    /// what the function is for, and it is how the kernel's
    /// `init_per_cpu__x = ABSOLUTE(x) + __per_cpu_load` stays absolute.
    /// Whether this expression's value is tied to a place in the image: the
    /// location counter, another symbol, or a section's address or size.
    ///
    /// GNU ld gives an assigned symbol the section its EXPRESSION belongs
    /// to, not the section its value happens to land in. `_text = .` is
    /// relative to the section the dot is in; `real_mode_seg = 0` is
    /// absolute even though zero is also the address of the first section —
    /// and the kernel's real-mode relocation tool reads that difference,
    /// emitting a segment fixup only for the absolute one.
    pub fn is_place_relative(&self) -> bool {
        match self {
            Expr::Dot
            | Expr::Sym(_)
            | Expr::Addr(_)
            | Expr::LoadAddr(_)
            | Expr::Defined(_)
            | Expr::SizeOfHeaders => true,
            // ABSOLUTE() is exactly the instruction to stop being relative.
            Expr::Absolute(_) => false,
            Expr::Neg(a)
            | Expr::Not(a)
            | Expr::LogicalNot(a)
            | Expr::SegmentStart(a)
            | Expr::Assert(a, _)
            | Expr::DataSegmentEnd(a) => a.is_place_relative(),
            Expr::Bin(_, a, b)
            | Expr::Max(a, b)
            | Expr::Min(a, b)
            | Expr::DataSegmentAlign(a, b)
            | Expr::DataSegmentRelroEnd(a, b) => a.is_place_relative() || b.is_place_relative(),
            Expr::Cond(c, a, b) => {
                c.is_place_relative() || a.is_place_relative() || b.is_place_relative()
            }
            Expr::Align(v, a) => {
                // `ALIGN(n)` with no value aligns the location counter.
                v.as_ref().is_none_or(|v| v.is_place_relative()) || a.is_place_relative()
            }
            _ => false,
        }
    }

    pub fn has_absolute(&self) -> bool {
        match self {
            Expr::Absolute(_) => true,
            Expr::Neg(a)
            | Expr::Not(a)
            | Expr::LogicalNot(a)
            | Expr::SegmentStart(a)
            | Expr::Assert(a, _)
            | Expr::DataSegmentEnd(a) => a.has_absolute(),
            Expr::Bin(_, a, b)
            | Expr::Max(a, b)
            | Expr::Min(a, b)
            | Expr::DataSegmentAlign(a, b)
            | Expr::DataSegmentRelroEnd(a, b) => a.has_absolute() || b.has_absolute(),
            Expr::Cond(c, a, b) => c.has_absolute() || a.has_absolute() || b.has_absolute(),
            Expr::Align(v, a) => v.as_ref().is_some_and(|v| v.has_absolute()) || a.has_absolute(),
            _ => false,
        }
    }

    /// Symbol names this expression reads.
    pub fn symbol_refs<'a>(&'a self, out: &mut Vec<&'a str>) {
        match self {
            Expr::Sym(n) | Expr::Defined(n) => out.push(n),
            Expr::Neg(a)
            | Expr::Not(a)
            | Expr::LogicalNot(a)
            | Expr::Absolute(a)
            | Expr::SegmentStart(a)
            | Expr::Assert(a, _)
            | Expr::DataSegmentEnd(a) => a.symbol_refs(out),
            Expr::Bin(_, a, b)
            | Expr::Max(a, b)
            | Expr::Min(a, b)
            | Expr::DataSegmentAlign(a, b)
            | Expr::DataSegmentRelroEnd(a, b) => {
                a.symbol_refs(out);
                b.symbol_refs(out);
            }
            Expr::Cond(c, a, b) => {
                c.symbol_refs(out);
                a.symbol_refs(out);
                b.symbol_refs(out);
            }
            Expr::Align(v, a) => {
                if let Some(v) = v {
                    v.symbol_refs(out);
                }
                a.symbol_refs(out);
            }
            _ => {}
        }
    }

    /// Output section names this expression asks the address of. A typo in
    /// one cannot be caught while evaluating — the walk answers a section it
    /// has not reached yet from the previous pass — so callers check the
    /// names against the real output sections first.
    pub fn address_refs<'a>(&'a self, out: &mut Vec<&'a str>) {
        match self {
            Expr::Addr(n) | Expr::LoadAddr(n) => out.push(n),
            Expr::Neg(a)
            | Expr::Not(a)
            | Expr::LogicalNot(a)
            | Expr::Absolute(a)
            | Expr::SegmentStart(a)
            | Expr::Assert(a, _)
            | Expr::DataSegmentEnd(a) => a.address_refs(out),
            Expr::Bin(_, a, b)
            | Expr::Max(a, b)
            | Expr::Min(a, b)
            | Expr::DataSegmentAlign(a, b)
            | Expr::DataSegmentRelroEnd(a, b) => {
                a.address_refs(out);
                b.address_refs(out);
            }
            Expr::Cond(c, a, b) => {
                c.address_refs(out);
                a.address_refs(out);
                b.address_refs(out);
            }
            Expr::Align(v, a) => {
                if let Some(v) = v {
                    v.address_refs(out);
                }
                a.address_refs(out);
            }
            _ => {}
        }
    }
}

/// Identity of one assignment in linker-script document order.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AssignId(u32);

impl AssignId {
    #[inline]
    pub const fn from_u32(value: u32) -> Self {
        Self(value)
    }

    #[inline]
    pub const fn get(self) -> u32 {
        self.0
    }
}

const _: [(); 4] = [(); std::mem::size_of::<AssignId>()];

/// Identity of one data command in linker-script document order.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DataCommandId(u32);

impl DataCommandId {
    #[inline]
    pub const fn from_u32(value: u32) -> Self {
        Self(value)
    }

    #[inline]
    pub const fn get(self) -> u32 {
        self.0
    }
}

const _: [(); 4] = [(); std::mem::size_of::<DataCommandId>()];

/// `symbol = expr;`, `. = expr;`, `PROVIDE(symbol = expr)`.
#[derive(Debug, Clone)]
pub struct Assign {
    /// Position among all the script's assignments, in document order. The
    /// binning pass records what `.` was worth at each assignment inside an
    /// output section body, keyed by this; layout reads it back.
    pub id: AssignId,
    /// The assigned name; `.` means the location counter.
    pub name: String,
    pub expr: Expr,
    /// `PROVIDE`: define the symbol only if something referenced it and
    /// nothing defined it.
    pub provide: bool,
    /// `HIDDEN`/`PROVIDE_HIDDEN`: STV_HIDDEN, not exported.
    pub hidden: bool,
}

impl Assign {
    pub fn is_dot(&self) -> bool {
        self.name == "."
    }

    /// How this dot assignment moves the location counter, when that can be
    /// answered without knowing where the section will land. Binning has to
    /// place an output section's contents before layout picks its address,
    /// so only these relative forms are honored inside a section body.
    pub fn dot_step(&self, env: &dyn Env) -> Option<DotStep> {
        debug_assert!(self.is_dot());
        match &self.expr {
            Expr::Align(None, a) => Some(DotStep::Align(eval(a, env).ok()?)),
            Expr::Align(Some(v), a) if **v == Expr::Dot => Some(DotStep::Align(eval(a, env).ok()?)),
            Expr::Bin(BinOp::Add, a, b) if **a == Expr::Dot => {
                Some(DotStep::Advance(eval(b, env).ok()?))
            }
            _ => None,
        }
    }
}

/// The effect of a `. = ...` inside an output section body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DotStep {
    /// `. = ALIGN(n)`: round the section-relative cursor up to `n`.
    Align(u64),
    /// `. += n` / `. = . + n`: leave `n` bytes of padding.
    Advance(u64),
}

/// An environment for expressions that must be answerable before layout:
/// constants and page sizes only.
pub struct ConstEnv {
    pub max_page_size: u64,
    pub common_page_size: u64,
}

impl Env for ConstEnv {
    fn dot(&self) -> u64 {
        0
    }
    fn symbol(&self, _: &str) -> Option<u64> {
        None
    }
    fn section(&self, _: &str) -> Option<(u64, u64)> {
        None
    }
    fn headers_size(&self) -> u64 {
        0
    }
    fn max_page_size(&self) -> u64 {
        self.max_page_size
    }
    fn common_page_size(&self) -> u64 {
        self.common_page_size
    }
}
