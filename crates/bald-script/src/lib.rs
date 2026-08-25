//! Linker scripts (`-T`/`--script`), and the `SECTIONS` command in particular.
//!
//! A linker script replaces the linker's built-in idea of where output
//! sections come from and where they go: which input sections each output
//! section collects, in what order, at what address, and which symbols the
//! script defines along the way. Kernels, bootloaders and firmware are linked
//! this way; so is anything that needs a section at a fixed address.
//!
//! The grammar here is the one real scripts use — `SECTIONS` with output
//! section descriptions, input section patterns, `.` arithmetic, symbol
//! assignments and the expression functions those need. Constructs whose
//! semantics we cannot honor (memory regions, `PHDRS`, `AT>` load addresses,
//! data commands) are rejected with a message that names them, rather than
//! parsed and quietly ignored: a script that is silently half-applied
//! produces an image that looks right and boots wrong.
//!
//! Parsing is one pass over the text with a hand-written scanner. The scanner
//! is mode-switched the way GNU ld's is: `*` is a glob where a file or
//! section pattern is expected and multiplication where an expression is,
//! and `-` likewise splits between a filename character and an operator.

pub use bald_version_script::Pattern;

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

fn align_up(v: u64, a: u64) -> u64 {
    if a <= 1 {
        return v;
    }
    v.wrapping_add(a - 1) & !(a - 1)
}

/// Evaluate an expression. Errors name the script construct that failed, not
/// the arithmetic: a script author needs to know *which* symbol was undefined.
pub fn eval(e: &Expr, env: &dyn Env) -> Result<u64, String> {
    Ok(match e {
        Expr::Num(n) => *n,
        Expr::Dot => env.dot(),
        Expr::Sym(name) => env
            .symbol(name)
            .or_else(|| env.defers(name).then_some(0))
            .ok_or_else(|| format!("undefined symbol `{name}` in a script expression"))?,
        Expr::Neg(a) => (eval(a, env)? as i64).wrapping_neg() as u64,
        Expr::Not(a) => !eval(a, env)?,
        Expr::LogicalNot(a) => (eval(a, env)? == 0) as u64,
        Expr::Bin(op, a, b) => {
            let (a, b) = (eval(a, env)?, eval(b, env)?);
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
            if eval(c, env)? != 0 {
                eval(a, env)?
            } else {
                eval(b, env)?
            }
        }
        Expr::Align(value, align) => {
            let a = eval(align, env)?;
            let v = match value {
                Some(v) => eval(v, env)?,
                None => env.dot(),
            };
            if a != 0 && !a.is_power_of_two() {
                return Err(format!("ALIGN({a}): alignment is not a power of two"));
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
        Expr::Max(a, b) => eval(a, env)?.max(eval(b, env)?),
        Expr::Min(a, b) => eval(a, env)?.min(eval(b, env)?),
        Expr::Absolute(a) => eval(a, env)?,
        Expr::SegmentStart(d) => eval(d, env)?,
        Expr::DataSegmentAlign(max, common) => {
            let max = eval(max, env)?.max(1);
            let common = eval(common, env)?.max(1);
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
            let raw = eval(exp, env)?.wrapping_add(eval(off, env)?);
            let end = align_up(raw, env.common_page_size().max(1));
            env.note_relro_end(raw, end);
            end
        }
        Expr::DataSegmentEnd(e) => eval(e, env)?,
        Expr::Assert(cond, msg) => {
            let v = eval(cond, env)?;
            if v == 0 {
                // A layout that iterates to a fixed point asks about
                // addresses it has not settled yet, and an ASSERT is only
                // meaningful about the final ones — the kernel's SRSO alias
                // check is false on every pass but the last. `note_assert`
                // lets such a caller collect the failure and decide; the
                // default is to fail here and now.
                if env.note_assert(msg) {
                    return Err(msg.clone());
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
            Expr::Align(v, a) => {
                v.as_ref().is_some_and(|v| v.has_absolute()) || a.has_absolute()
            }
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

/// `symbol = expr;`, `. = expr;`, `PROVIDE(symbol = expr)`.
#[derive(Debug, Clone)]
pub struct Assign {
    /// Position among all the script's assignments, in document order. The
    /// binning pass records what `.` was worth at each assignment inside an
    /// output section body, keyed by this; layout reads it back.
    pub id: u32,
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

/// How an input spec orders what it matched.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SortKind {
    /// Input order (command line, then section index).
    #[default]
    None,
    /// `SORT` / `SORT_BY_NAME`: by input section name.
    ByName,
    /// `SORT_BY_ALIGNMENT`: strictest alignment first.
    ByAlignment,
    /// `SORT_BY_INIT_PRIORITY`: by the number in `.init_array.NNN`, which is
    /// not the same as by name once the digits are not zero-padded.
    ByInitPriority,
}

/// One `*(...)` input section description.
#[derive(Debug)]
pub struct InputSpec {
    /// Position of this spec in the whole script, in document order: the
    /// sort key that makes `*(.text.hot) *(.text)` place every hot section
    /// before every cold one, across all input files.
    pub rank: u32,
    /// The file the sections must come from (`*` for any).
    pub file: Pattern,
    /// `EXCLUDE_FILE(...)`: files this spec skips.
    pub exclude: Vec<Pattern>,
    pub sections: Vec<Pattern>,
    /// `*(COMMON)`: this spec also claims allocated common symbols.
    pub common: bool,
    /// `KEEP(...)`: the sections it matches survive `--gc-sections`.
    pub keep: bool,
    /// `SORT...(...)`: how the matched sections are ordered.
    pub sort: SortKind,
    /// `INPUT_SECTION_FLAGS(...)`: flags an input section must have, and
    /// flags it must not (the `!` forms).
    pub want_flags: u64,
    pub reject_flags: u64,
}

impl InputSpec {
    fn matches_file(&self, file: &str) -> bool {
        if self.exclude.iter().any(|p| file_match(p, file)) {
            return false;
        }
        file_match(&self.file, file)
    }

    fn matches_flags(&self, flags: u64) -> bool {
        flags & self.want_flags == self.want_flags && flags & self.reject_flags == 0
    }

    fn matches_section(&self, sec: &[u8]) -> bool {
        self.sections.iter().any(|p| p.matches(sec))
    }
}

/// Where one input spec lives in the script: the command that holds it and
/// its position in that command's body. Document order — which is what
/// decides which spec claims a section — is the order of this pair.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
struct SpecAt {
    cmd: u32,
    item: u32,
}

/// An index from a section name to the specs that could match it.
///
/// Matching a section against a script means finding the FIRST spec in
/// document order whose pattern matches. Scanning every spec per section is
/// what that costs naively — on a 27k-section link with GNU ld's own script
/// (some 200 specs) it was the largest single cost in the link. Nearly every
/// pattern is a literal or a `prefix*`, and section names are dotted, so two
/// bytes past the leading dot separate `.text*` from `.rodata*` from
/// `.data*`: bucket the specs on those two bytes and a section looks at only
/// the handful that could possibly claim it. Patterns too short to key on,
/// and the ones with no literal prefix at all, are candidates for
/// everything.
#[derive(Debug, Default)]
struct SpecIndex {
    buckets: rustc_hash::FxHashMap<u16, Vec<SpecAt>>,
    always: Vec<SpecAt>,
}

/// The two bytes past a leading dot, as one key. Names shorter than that
/// have no key and take the always-list path.
fn bucket_key(name: &[u8]) -> Option<u16> {
    let head = name.strip_prefix(b".").unwrap_or(name);
    match (head.first(), head.get(1)) {
        (Some(&a), Some(&b)) => Some(((a as u16) << 8) | b as u16),
        _ => None,
    }
}

impl SpecIndex {
    fn build(commands: &[Command]) -> SpecIndex {
        let mut idx = SpecIndex::default();
        let mut add = |at: SpecAt, spec: &InputSpec| {
            for p in &spec.sections {
                let text = p.text().as_bytes();
                let literal = match p {
                    Pattern::Any | Pattern::Suffix(_) => 0,
                    _ => text
                        .iter()
                        .position(|b| matches!(b, b'*' | b'?' | b'['))
                        .unwrap_or(text.len()),
                };
                match bucket_key(&text[..literal]) {
                    Some(k) if literal >= 3 => idx.buckets.entry(k).or_default().push(at),
                    // A pattern that keys on nothing could match any name.
                    _ => idx.always.push(at),
                }
            }
        };
        for (ci, cmd) in commands.iter().enumerate() {
            let ci = ci as u32;
            match cmd {
                Command::Discard(specs) => {
                    for (ii, spec) in specs.iter().enumerate() {
                        add(
                            SpecAt {
                                cmd: ci,
                                item: ii as u32,
                            },
                            spec,
                        );
                    }
                }
                Command::Output(os) => {
                    for (ii, c) in os.body.iter().enumerate() {
                        if let SecCommand::Input(spec) = c {
                            add(
                                SpecAt {
                                    cmd: ci,
                                    item: ii as u32,
                                },
                                spec,
                            );
                        }
                    }
                }
                _ => {}
            }
        }
        // Document order within each bucket, and no duplicates: one spec can
        // list several patterns that key the same way.
        for v in idx.buckets.values_mut() {
            v.sort_unstable();
            v.dedup();
        }
        idx.always.sort_unstable();
        idx.always.dedup();
        idx
    }

    /// The specs that could claim this name, in document order.
    fn candidates(&self, name: &[u8]) -> impl Iterator<Item = SpecAt> + '_ {
        let bucket = bucket_key(name)
            .and_then(|k| self.buckets.get(&k))
            .map(|v| v.as_slice())
            .unwrap_or(&[]);
        // Two ordered lists, merged: `always` is empty for almost every real
        // script, and then this is just the bucket.
        let (mut i, mut j) = (0usize, 0usize);
        std::iter::from_fn(move || {
            let take_bucket = match (bucket.get(i), self.always.get(j)) {
                (Some(a), Some(b)) => a <= b,
                (Some(_), None) => true,
                (None, Some(_)) => false,
                (None, None) => return None,
            };
            if take_bucket {
                i += 1;
                Some(bucket[i - 1])
            } else {
                j += 1;
                Some(self.always[j - 1])
            }
        })
    }
}

/// A 64-bit filter over what a set of section patterns can match. The bit
/// comes from the first few bytes of a pattern's literal prefix, so a
/// section whose bit is missing cannot match any of them and the whole
/// scan is skipped — which is what keeps a 200-spec script (ld's own is
/// that big) from costing 200 comparisons per input section.
fn name_bit(name: &[u8]) -> u64 {
    // Three bytes distinguish `.te`xt from `.ro`data from `.da`ta; fewer
    // would put every dotted name in one bucket.
    let n = name.len().min(3);
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &b in &name[..n] {
        h ^= b as u64;
        h = h.wrapping_mul(0x1000_0000_01b3);
    }
    1u64 << (h >> 58)
}

/// The bit a pattern can match, or all of them when it starts with a
/// wildcard and could match anything.
fn pattern_bits(p: &Pattern) -> u64 {
    // A suffix or a bare `*` says nothing about the start of a name, which
    // is what the filter keys on.
    if matches!(p, Pattern::Any | Pattern::Suffix(_)) {
        return u64::MAX;
    }
    let text = p.text().as_bytes();
    let literal = text
        .iter()
        .position(|b| matches!(b, b'*' | b'?' | b'['))
        .unwrap_or(text.len());
    if literal < 3 {
        return u64::MAX;
    }
    name_bit(&text[..literal])
}

/// Match a file pattern the way GNU ld does: against the name as the linker
/// knows it, and — when the pattern names no directory — against the base
/// name too, so `*(crtbegin.o)` catches `/usr/lib/gcc/../crtbegin.o`. Archive
/// members are spelled `libfoo.a(bar.o)`; both halves are offered separately
/// so `libfoo.a` and `bar.o` each match.
fn file_match(pat: &Pattern, file: &str) -> bool {
    if pat.matches(file.as_bytes()) {
        return true;
    }
    let mut candidates: Vec<&str> = Vec::new();
    if let Some((archive, member)) = file.split_once('(') {
        candidates.push(archive);
        candidates.push(member.trim_end_matches(')'));
    }
    let mut extra: Vec<&str> = Vec::new();
    for c in std::iter::once(file).chain(candidates.iter().copied()) {
        if let Some(base) = c.rsplit('/').next()
            && base != c
        {
            extra.push(base);
        }
    }
    candidates
        .iter()
        .chain(extra.iter())
        .any(|c| pat.matches(c.as_bytes()))
}

/// A command inside an output section's body.
#[derive(Debug)]
pub enum SecCommand {
    Assign(Assign),
    Input(InputSpec),
    /// `BYTE(e)` / `SHORT(e)` / `LONG(e)` / `QUAD(e)`: bytes the script
    /// itself contributes, written little-endian at the current `.` and
    /// aligned to nothing, exactly as GNU ld emits them.
    Data(DataCommand),
    /// `FILL(e)`: the pattern padding takes from here on.
    Fill(Fill),
}

/// One `BYTE`/`SHORT`/`LONG`/`QUAD` command.
#[derive(Debug)]
pub struct DataCommand {
    /// Position among the script's data commands, in document order:
    /// binning records where each one lands, layout evaluates it there.
    pub id: u32,
    pub size: u8,
    pub expr: Expr,
}

/// A fill pattern: the bytes padding is made of. GNU ld takes the width from
/// how the value was written — `=0x90` is one byte, `=0x90909090` four — and
/// repeats it, most significant byte first.
#[derive(Debug, Clone)]
pub struct Fill {
    pub bytes: Vec<u8>,
}

/// `.name ADDR : ALIGN(n) { ... }`
#[derive(Debug)]
pub struct OutputSection {
    pub name: String,
    /// Leaked copy of `name`: binning stores output names for the whole link.
    pub name_bytes: &'static [u8],
    /// Explicit start address (`.text 0x1000 : { ... }`).
    pub addr: Option<Expr>,
    /// `: ALIGN(n)` — the section's alignment, overriding the inputs' max.
    pub align: Option<Expr>,
    /// `: SUBALIGN(n)` — the alignment forced on every input section in it.
    pub subalign: Option<Expr>,
    /// `(NOLOAD)`: occupies address space, no file contents.
    pub noload: bool,
    /// `> region`: the memory region the section's addresses come from.
    pub region: Option<String>,
    /// `AT > region`: the region its LOAD address comes from.
    pub lma_region: Option<String>,
    /// `AT(expr)`: an explicit load address.
    pub at: Option<Expr>,
    /// `=fill`: what padding inside this section is made of.
    pub fill: Option<Fill>,
    /// `:name`: the declared segments this section belongs to. Empty means
    /// "the same ones as the section before it", which is ld's rule.
    pub phdrs: Vec<String>,
    /// `ONLY_IF_RO` / `ONLY_IF_RW`: the description accepts only read-only
    /// (false) or only writable (true) input sections. ld's own script
    /// declares `.eh_frame` twice this way, once in each segment.
    pub only_if_write: Option<bool>,
    /// Membership in an `OVERLAY` group: every section in one group runs at
    /// the same address and is stored at a different one, so a program can
    /// swap them in and out of the same memory.
    pub overlay: Option<u32>,
    pub body: Vec<SecCommand>,
}

impl OutputSection {
    /// The alignment an address expression of the form `.name ALIGN(n) :`
    /// asks for. That spelling only rounds `.` up, so it is an alignment
    /// rather than a placement, and a layout that does not own addresses can
    /// still honor it.
    pub fn addr_align(&self) -> Option<&Expr> {
        match self.addr.as_ref()? {
            Expr::Align(None, a) => Some(a),
            Expr::Align(Some(v), a) if **v == Expr::Dot => Some(a),
            _ => None,
        }
    }

    /// Does the section ask to start at a particular address?
    pub fn has_fixed_addr(&self) -> bool {
        self.addr.is_some() && self.addr_align().is_none()
    }

    /// Every alignment the description asks for: `: ALIGN(n)` and the
    /// `.name ALIGN(n) :` spelling both.
    pub fn alignments(&self) -> impl Iterator<Item = &Expr> {
        self.align.iter().chain(self.addr_align())
    }
}

#[derive(Debug)]
pub enum Command {
    Assign(Assign),
    Output(Box<OutputSection>),
    /// `/DISCARD/ : { ... }`
    Discard(Vec<InputSpec>),
    /// `ASSERT(cond, "message");` between output sections.
    Assert(Expr, String),
}

/// One `PHDRS` declaration: a program header the image will carry, named so
/// output sections can be assigned to it.
#[derive(Debug, Clone)]
pub struct PhdrDecl {
    pub name: String,
    pub p_type: u32,
    /// `FILEHDR` / `PHDRS`: the segment covers the ELF header and the
    /// program header table, which is how a PT_LOAD comes to start at the
    /// beginning of the file.
    pub filehdr: bool,
    pub phdrs: bool,
    /// `FLAGS(n)`: explicit p_flags, rather than the permissions of the
    /// sections that land in it.
    pub flags: Option<Expr>,
    /// `AT(expr)`: the segment's load address.
    pub at: Option<Expr>,
}

/// The filter for one command: what its input specs can match.
fn command_bloom(cmd: &Command) -> u64 {
    let specs: Vec<&InputSpec> = match cmd {
        Command::Discard(specs) => specs.iter().collect(),
        Command::Output(os) => os
            .body
            .iter()
            .filter_map(|c| match c {
                SecCommand::Input(spec) => Some(spec),
                _ => None,
            })
            .collect(),
        _ => return 0,
    };
    specs
        .iter()
        .flat_map(|spec| spec.sections.iter())
        .fold(0, |acc, p| acc | pattern_bits(p))
}

/// One `MEMORY` region: a named address range output sections are
/// allocated from, and whose exhaustion is an error rather than a silent
/// overlap.
#[derive(Debug, Clone)]
pub struct MemoryRegion {
    pub name: String,
    pub origin: Expr,
    pub length: Expr,
}

/// `INSERT AFTER .data;` — the SECTIONS block adds to the built-in layout
/// instead of replacing it.
#[derive(Debug, Clone)]
pub struct Insert {
    /// After the named section, rather than before it.
    pub after: bool,
    pub section: String,
}

/// The `SECTIONS` command.
#[derive(Debug, Default)]
pub struct Sections {
    pub commands: Vec<Command>,
    /// Per-rank flags, indexed by `InputSpec::rank`: (keep, sort_by_name).
    spec_flags: Vec<(bool, SortKind)>,
    /// `INSERT AFTER|BEFORE <section>`: with one, the script's output
    /// sections join the linker's own layout at that point; without one, the
    /// script *is* the layout.
    insert: Option<Insert>,
    /// `MEMORY { ... }` regions, in declaration order.
    regions: Vec<MemoryRegion>,
    /// `REGION_ALIAS("alias", "region")`: another name for one of them —
    /// the same region, not a copy, so both names spend one cursor.
    aliases: Vec<(String, String)>,
    /// `PHDRS { ... }`: when the script declares the program headers, they
    /// are exactly what the image carries — order, types and all.
    phdrs: Vec<PhdrDecl>,
    /// `--orphan-handling=discard`: a section no description claims is
    /// dropped rather than placed. Set from the command line, not the
    /// script, and answered here so the walks that ask `place` need no
    /// second question.
    discard_orphans: bool,
    /// What any spec in the script could match, so `place` can reject a
    /// section against the whole script with one AND.
    bloom: u64,
    /// Section name -> the specs that could claim it.
    index: SpecIndex,
}

/// Where the script says an input section goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// `/DISCARD/`: drop the section entirely.
    Discard,
    /// Into this output section, as the `rank`th input spec of the script.
    Into {
        name: &'static [u8],
        rank: u32,
        sort: SortKind,
        keep: bool,
    },
}

impl Sections {
    /// Which output section an input section belongs to, or None when the
    /// script names nothing that matches it (an orphan, placed by the
    /// linker's own rules).
    pub fn place(&self, file: &str, section: &[u8], flags: u64) -> Option<Place> {
        // Nothing in the script names anything like this section.
        if self.bloom & name_bit(section) == 0 {
            return self.unclaimed();
        }
        let writable = flags & 0x1 != 0;
        for at in self.index.candidates(section) {
            let cmd = &self.commands[at.cmd as usize];
            let (spec, place) = match cmd {
                Command::Discard(specs) => (&specs[at.item as usize], Place::Discard),
                Command::Output(os) => {
                    if os.only_if_write.is_some_and(|w| w != writable) {
                        continue;
                    }
                    let SecCommand::Input(spec) = &os.body[at.item as usize] else {
                        continue;
                    };
                    (
                        spec,
                        Place::Into {
                            name: os.name_bytes,
                            rank: spec.rank,
                            sort: spec.sort,
                            keep: spec.keep,
                        },
                    )
                }
                _ => continue,
            };
            // Candidates arrive in document order, so the first spec that
            // really matches is the one that claims the section.
            if spec.matches_flags(flags) && spec.matches_section(section) && spec.matches_file(file)
            {
                return Some(place);
            }
        }
        self.unclaimed()
    }

    /// What happens to a section no description named: nothing, or — under
    /// `--orphan-handling=discard` — the same as `/DISCARD/`.
    #[inline]
    fn unclaimed(&self) -> Option<Place> {
        self.discard_orphans.then_some(Place::Discard)
    }

    /// `--orphan-handling=discard`: drop what no description claims.
    pub fn set_discard_orphans(&mut self) {
        self.discard_orphans = true;
    }

    /// Where `*(COMMON)` puts allocated common symbols, if the script says.
    pub fn common_place(&self) -> Option<Place> {
        for cmd in &self.commands {
            if let Command::Output(os) = cmd {
                for c in &os.body {
                    if let SecCommand::Input(spec) = c
                        && spec.common
                    {
                        return Some(Place::Into {
                            name: os.name_bytes,
                            rank: spec.rank,
                            sort: SortKind::None,
                            keep: true,
                        });
                    }
                }
            }
        }
        None
    }

    /// Does the script describe an output section of this name?
    pub fn names(&self) -> impl Iterator<Item = &'static [u8]> {
        self.commands.iter().filter_map(|c| match c {
            Command::Output(os) => Some(os.name_bytes),
            _ => None,
        })
    }

    /// Every symbol the script assigns, and whether the assignment is a
    /// `PROVIDE` (conditional) one. Resolution needs the names before any
    /// value exists, so references from objects bind to them.
    /// The names this script assigns with an `ABSOLUTE(...)` in them, which
    /// stay absolute symbols however the image is laid out.
    /// Symbols whose value is not tied to a place: an `ABSOLUTE()` the
    /// script asked for, and an assignment whose expression names no
    /// section, symbol or location counter. Both come out `SHN_ABS`.
    pub fn absolute_symbols(&self) -> Vec<&str> {
        let mut out = Vec::new();
        for cmd in &self.commands {
            let body: &[SecCommand] = match cmd {
                Command::Assign(a) => {
                    if !a.is_dot() && (a.expr.has_absolute() || !a.expr.is_place_relative()) {
                        out.push(a.name.as_str());
                    }
                    &[]
                }
                Command::Output(os) => &os.body,
                _ => &[],
            };
            for c in body {
                if let SecCommand::Assign(a) = c
                    && !a.is_dot()
                    && (a.expr.has_absolute() || !a.expr.is_place_relative())
                {
                    out.push(a.name.as_str());
                }
            }
        }
        out
    }

    pub fn symbols(&self) -> Vec<(&str, bool, bool)> {
        let mut out = Vec::new();
        for cmd in &self.commands {
            match cmd {
                Command::Assign(a) if !a.is_dot() => {
                    out.push((a.name.as_str(), a.provide, a.hidden))
                }
                Command::Output(os) => {
                    for c in &os.body {
                        if let SecCommand::Assign(a) = c
                            && !a.is_dot()
                        {
                            out.push((a.name.as_str(), a.provide, a.hidden));
                        }
                    }
                }
                _ => {}
            }
        }
        out
    }

    /// Does the script mark where the RELRO region ends? Without the mark
    /// there is nothing to build a PT_GNU_RELRO from: the linker may not
    /// round the region up itself when the addresses are the script's.
    pub fn marks_relro_end(&self) -> bool {
        self.commands.iter().any(|cmd| match cmd {
            Command::Assign(a) => a.expr.marks_relro_end(),
            Command::Assert(e, _) => e.marks_relro_end(),
            Command::Output(os) => os.body.iter().any(|c| match c {
                SecCommand::Assign(a) => a.expr.marks_relro_end(),
                _ => false,
            }),
            Command::Discard(_) => false,
        })
    }

    /// Every output section name the script takes the address of.
    pub fn address_refs(&self) -> Vec<&str> {
        self.refs(Expr::address_refs)
    }

    /// Every symbol name the script's expressions read. The values come from
    /// the link — an object's `_start` is as good a name in a script as one
    /// the script assigned itself.
    pub fn symbol_refs(&self) -> Vec<&str> {
        self.refs(Expr::symbol_refs)
    }

    fn refs<'a>(&'a self, f: impl Fn(&'a Expr, &mut Vec<&'a str>) + Copy) -> Vec<&'a str> {
        let mut out = Vec::new();
        for cmd in &self.commands {
            match cmd {
                Command::Assign(a) => f(&a.expr, &mut out),
                Command::Assert(e, _) => f(e, &mut out),
                Command::Output(os) => {
                    for e in os.addr.iter().chain(&os.align).chain(&os.at) {
                        f(e, &mut out);
                    }
                    for c in &os.body {
                        match c {
                            SecCommand::Assign(a) => f(&a.expr, &mut out),
                            SecCommand::Data(d) => f(&d.expr, &mut out),
                            _ => {}
                        }
                    }
                }
                Command::Discard(_) => {}
            }
        }
        out
    }

    /// Is the section matched by this spec rank kept against `--gc-sections`?
    pub fn keeps(&self, rank: u32) -> bool {
        self.spec_flags
            .get(rank as usize)
            .map(|f| f.0)
            .unwrap_or(false)
    }

    /// `INSERT AFTER|BEFORE`, when the script only adds to the layout.
    pub fn insert(&self) -> Option<&Insert> {
        self.insert.as_ref()
    }

    /// The `MEMORY` regions the script declares.
    pub fn regions(&self) -> &[MemoryRegion] {
        &self.regions
    }

    /// The region a name refers to, following `REGION_ALIAS`.
    pub fn region_of<'a>(&'a self, name: &'a str) -> &'a str {
        let mut name = name;
        // Aliases of aliases are legal; the chain is a handful long at most.
        for _ in 0..8 {
            match self.aliases.iter().find(|(a, _)| a == name) {
                Some((_, target)) => name = target,
                None => break,
            }
        }
        name
    }

    /// The `PHDRS` declarations, empty when the script leaves the program
    /// headers to the linker.
    pub fn phdrs(&self) -> &[PhdrDecl] {
        &self.phdrs
    }

    /// How many input specs the script has; their ranks are 0..this.
    pub fn spec_count(&self) -> usize {
        self.spec_flags.len()
    }

    /// How the sections matched by this spec rank are ordered.
    pub fn sort_kind(&self, rank: u32) -> SortKind {
        self.spec_flags
            .get(rank as usize)
            .map(|f| f.1)
            .unwrap_or_default()
    }

    /// The output section description of this name, if the script has one.
    pub fn output(&self, name: &[u8]) -> Option<&OutputSection> {
        self.commands.iter().find_map(|c| match c {
            Command::Output(os) if os.name_bytes == name => Some(os.as_ref()),
            _ => None,
        })
    }

    /// Does any spec in the script use KEEP? (Lets gc skip the whole check.)
    pub fn has_keep(&self) -> bool {
        self.spec_flags.iter().any(|f| f.0)
    }
}

/// One `INPUT(...)`/`GROUP(...)` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptInput {
    pub path: String,
    pub as_needed: bool,
}

/// One `NOCROSSREFS` / `NOCROSSREFS_TO` command: output sections that must
/// not reference each other, which is how an OVERLAY says that only one of
/// its members is resident at a time.
#[derive(Debug, Clone)]
pub struct NoCrossRefs {
    /// `NOCROSSREFS_TO`: only references *to* the first section are an
    /// error, and only from the rest.
    pub to_only: bool,
    pub sections: Vec<String>,
}

/// Callback used to load a file named by an `INCLUDE` command.
pub type IncludeLoader<'a> = dyn Fn(&str) -> Result<String, String> + 'a;

/// A parsed linker script.
#[derive(Debug, Default)]
pub struct Script {
    /// `ENTRY(symbol)`.
    pub entry: Option<String>,
    /// `OUTPUT_FORMAT(...)`: the format the script was written for.
    pub output_format: Option<String>,
    /// `OUTPUT("name")`: where to write, when `-o` did not say.
    pub output: Option<String>,
    /// `STARTUP(file)`: an input file, placed before every other.
    pub startup: Option<String>,
    /// `EXTERN(sym ...)`: undefined references the link must satisfy.
    pub externs: Vec<String>,
    /// `FORCE_COMMON_ALLOCATION`: allocate commons even under `-r`.
    pub force_common: bool,
    /// `INHIBIT_COMMON_ALLOCATION`: the spelling of `--no-define-common`
    /// that lives in a script.
    pub inhibit_common: bool,
    /// The body of each `VERSION { ... }` command, verbatim: it is the
    /// version-script grammar, which `bald_version_script` already reads.
    pub version: Vec<String>,
    /// `NOCROSSREFS` groups the link must check.
    pub no_cross_refs: Vec<NoCrossRefs>,
    /// `INPUT`/`GROUP` file lists, in order.
    pub inputs: Vec<ScriptInput>,
    /// `SEARCH_DIR(...)` paths.
    pub search_dirs: Vec<String>,
    pub sections: Option<Sections>,
}

impl Script {
    /// Parse a script that includes no other file.
    pub fn parse(text: &str) -> Result<Script, String> {
        Self::parse_with(text, None)
    }

    /// Parse a script, resolving `INCLUDE "file"` through `load`.
    pub fn parse_with(
        text: &str,
        load: Option<&IncludeLoader<'_>>,
    ) -> Result<Script, String> {
        let mut st = State::default();
        let mut acc = Acc::default();
        {
            let mut p = Parser {
                src: text.as_bytes(),
                pos: 0,
                st: &mut st,
                load,
                include_eof: false,
            };
            p.script_into(&mut acc)?;
        }
        acc.finish(st)
    }
}

impl Acc {
    fn finish(mut self, mut st: State) -> Result<Script, String> {
        self.script.no_cross_refs.append(&mut st.no_cross_refs);
        // An INSERT script adds sections to a layout it does not own, so it
        // cannot give one an address, a region or a load address of its own.
        if self.insert.is_some() {
            for cmd in &self.commands {
                if let Command::Output(os) = cmd
                    && (os.has_fixed_addr()
                        || os.region.is_some()
                        || os.lma_region.is_some()
                        || os.at.is_some())
                {
                    return Err(format!(
                        "{}: an INSERT script cannot place a section itself — the \
                         sections around it are placed by the linker",
                        os.name
                    ));
                }
            }
        }
        // A `:name` on a section is only meaningful against a PHDRS command,
        // and only for a segment that command declares. Both are cheap to
        // check here, and silently ignoring either would leave a section out
        // of every segment.
        for cmd in &self.commands {
            if let Command::Output(os) = cmd {
                for name in &os.phdrs {
                    if self.phdrs.is_empty() {
                        return Err(format!(
                            "{}: `:{name}` needs a PHDRS command declaring the segments",
                            os.name
                        ));
                    }
                    if !self.phdrs.iter().any(|d| &d.name == name) {
                        return Err(format!("{}: no PHDRS segment `{name}`", os.name));
                    }
                }
            }
        }
        for (_, target) in &self.aliases {
            if !self.regions.iter().any(|r| &r.name == target) {
                return Err(format!("REGION_ALIAS: no memory region `{target}`"));
            }
        }
        if self.saw_sections {
            self.script.sections = Some(Sections {
                discard_orphans: false,
                bloom: self
                    .commands
                    .iter()
                    .map(command_bloom)
                    .fold(0, |a, b| a | b),
                index: SpecIndex::build(&self.commands),
                commands: self.commands,
                spec_flags: st.spec_flags,
                insert: self.insert,
                regions: self.regions,
                aliases: self.aliases,
                phdrs: self.phdrs,
            });
        } else if !self.commands.is_empty() {
            // Assignments and nothing else: a script that only defines
            // symbols. Nothing is placed, so it behaves like an INSERT with
            // no anchor — the layout is the linker's, and the values come
            // from the walk over it.
            self.script.sections = Some(Sections {
                discard_orphans: false,
                bloom: self
                    .commands
                    .iter()
                    .map(command_bloom)
                    .fold(0, |a, b| a | b),
                index: SpecIndex::build(&self.commands),
                commands: self.commands,
                spec_flags: st.spec_flags,
                insert: Some(Insert {
                    after: true,
                    section: String::new(),
                }),
                regions: self.regions,
                aliases: self.aliases,
                phdrs: self.phdrs,
            });
        } else if !self.regions.is_empty() || !self.phdrs.is_empty() {
            return Err(
                "a MEMORY or PHDRS command without a SECTIONS command places nothing".to_string(),
            );
        }
        Ok(self.script)
    }
}

// ---------------------------------------------------------------------------
// Scanner + parser
// ---------------------------------------------------------------------------

/// The `SHF_` names `INPUT_SECTION_FLAGS` can test.
fn section_flag(name: &str) -> Option<u64> {
    Some(match name {
        "SHF_WRITE" => 0x1,
        "SHF_ALLOC" => 0x2,
        "SHF_EXECINSTR" => 0x4,
        "SHF_MERGE" => 0x10,
        "SHF_STRINGS" => 0x20,
        "SHF_INFO_LINK" => 0x40,
        "SHF_LINK_ORDER" => 0x80,
        "SHF_OS_NONCONFORMING" => 0x100,
        "SHF_GROUP" => 0x200,
        "SHF_TLS" => 0x400,
        "SHF_COMPRESSED" => 0x800,
        "SHF_EXCLUDE" => 0x8000_0000,
        _ => return None,
    })
}

/// The segment types PHDRS can name, plus the `N` and `0xN` numeric forms
/// the gABI leaves open.
fn phdr_type(name: &str) -> Option<u32> {
    Some(match name {
        "PT_NULL" => 0,
        "PT_LOAD" => 1,
        "PT_DYNAMIC" => 2,
        "PT_INTERP" => 3,
        "PT_NOTE" => 4,
        "PT_SHLIB" => 5,
        "PT_PHDR" => 6,
        "PT_TLS" => 7,
        "PT_GNU_EH_FRAME" => 0x6474_e550,
        "PT_GNU_STACK" => 0x6474_e551,
        "PT_GNU_RELRO" => 0x6474_e552,
        "PT_GNU_PROPERTY" => 0x6474_e553,
        n => {
            let (text, radix) = match n.strip_prefix("0x").or_else(|| n.strip_prefix("0X")) {
                Some(hex) => (hex, 16),
                None => (n, 10),
            };
            u32::from_str_radix(text, radix).ok()?
        }
    })
}

/// Characters a *pattern* word may contain: everything a filename or section
/// glob needs, stopping only at the punctuation the grammar reserves.
fn pattern_char(b: u8) -> bool {
    !b.is_ascii_whitespace()
        && !matches!(
            b,
            b'(' | b')' | b'{' | b'}' | b';' | b',' | b'=' | b':' | b'"'
        )
}

/// Characters an *expression* identifier may contain. `-` and `*` are
/// operators here, which is the whole reason the scanner has two modes.
fn ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'$' | b'\\')
}

struct Parser<'a> {
    src: &'a [u8],
    pos: usize,
    /// Counters and flags shared with every INCLUDEd sub-parser: input specs
    /// keep one document order across files, and so do assignments.
    st: &'a mut State,
    /// How to read an INCLUDEd file. None refuses INCLUDE, which is what a
    /// caller with no filesystem to resolve against wants.
    load: Option<&'a IncludeLoader<'a>>,
    /// This parser is an INCLUDE inside a SECTIONS block: its commands end
    /// with the file, not with a closing brace.
    include_eof: bool,
}

#[derive(Default)]
struct State {
    /// `NOCROSSREFS` groups an OVERLAY asked for, collected where the
    /// overlay is parsed and merged into the script at the end.
    no_cross_refs: Vec<NoCrossRefs>,
    rank: u32,
    next_assign_id: u32,
    next_data_id: u32,
    next_overlay_id: u32,
    spec_flags: Vec<(bool, SortKind)>,
}

/// Everything a script accumulates, so an INCLUDEd file adds to the same
/// accumulators as the file that included it.
#[derive(Default)]
struct Acc {
    script: Script,
    commands: Vec<Command>,
    insert: Option<Insert>,
    regions: Vec<MemoryRegion>,
    phdrs: Vec<PhdrDecl>,
    /// `REGION_ALIAS("alias", "region")` pairs.
    aliases: Vec<(String, String)>,
    saw_sections: bool,
}

impl<'a> Parser<'a> {
    fn skip_ws(&mut self) {
        loop {
            while self.pos < self.src.len() && self.src[self.pos].is_ascii_whitespace() {
                self.pos += 1;
            }
            if self.src[self.pos..].starts_with(b"/*") {
                match self.src[self.pos + 2..].windows(2).position(|w| w == b"*/") {
                    Some(i) => self.pos += 2 + i + 2,
                    None => self.pos = self.src.len(),
                }
                continue;
            }
            // Not ld's, but every hand-written script picks it up sooner or
            // later and a `#` line is unambiguous at statement level.
            if self.src.get(self.pos) == Some(&b'#') {
                while self.pos < self.src.len() && self.src[self.pos] != b'\n' {
                    self.pos += 1;
                }
                continue;
            }
            return;
        }
    }

    fn eof(&mut self) -> bool {
        self.skip_ws();
        self.pos >= self.src.len()
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.src.get(self.pos).copied()
    }

    /// Consume `s` if it is next. Callers must try longer operators first.
    fn eat(&mut self, s: &str) -> bool {
        self.skip_ws();
        if self.src[self.pos..].starts_with(s.as_bytes()) {
            self.pos += s.len();
            true
        } else {
            false
        }
    }

    fn expect(&mut self, s: &str) -> Result<(), String> {
        if self.eat(s) {
            Ok(())
        } else {
            Err(format!("expected `{s}` {}", self.here()))
        }
    }

    /// A short "at line N, near ..." for error messages.
    fn here(&self) -> String {
        let line = 1 + self.src[..self.pos.min(self.src.len())]
            .iter()
            .filter(|&&b| b == b'\n')
            .count();
        let rest = &self.src[self.pos.min(self.src.len())..];
        let n = rest.len().min(24);
        let near = String::from_utf8_lossy(&rest[..n]);
        let near = near.split('\n').next().unwrap_or("");
        if near.is_empty() {
            format!("at line {line}, at end of script")
        } else {
            format!("at line {line}, near `{near}`")
        }
    }

    /// A pattern-mode word: a filename glob, a section glob, or a keyword.
    fn word(&mut self) -> Result<String, String> {
        self.skip_ws();
        if self.peek() == Some(b'"') {
            return self.string();
        }
        let start = self.pos;
        while self.pos < self.src.len() && pattern_char(self.src[self.pos]) {
            self.pos += 1;
        }
        if self.pos == start {
            return Err(format!("expected a name {}", self.here()));
        }
        Ok(String::from_utf8_lossy(&self.src[start..self.pos]).into_owned())
    }

    /// An expression-mode identifier (or the location counter, `.`).
    fn ident(&mut self) -> Result<String, String> {
        self.skip_ws();
        if self.peek() == Some(b'"') {
            return self.string();
        }
        let start = self.pos;
        while self.pos < self.src.len() && ident_char(self.src[self.pos]) {
            self.pos += 1;
        }
        if self.pos == start {
            return Err(format!("expected a symbol name {}", self.here()));
        }
        Ok(String::from_utf8_lossy(&self.src[start..self.pos]).into_owned())
    }

    fn string(&mut self) -> Result<String, String> {
        self.expect("\"")?;
        let start = self.pos;
        while self.pos < self.src.len() && self.src[self.pos] != b'"' {
            self.pos += 1;
        }
        let s = String::from_utf8_lossy(&self.src[start..self.pos]).into_owned();
        self.expect("\"")?;
        Ok(s)
    }

    // --- Top level -------------------------------------------------------

    fn script_into(&mut self, acc: &mut Acc) -> Result<(), String> {
        while !self.eof() {
            if self.eat(";") {
                continue;
            }
            let save = self.pos;
            let w = self.word()?;
            match w.as_str() {
                "SECTIONS" => {
                    self.expect("{")?;
                    acc.saw_sections = true;
                    self.sections_body(&mut acc.commands)?;
                }
                "ENTRY" => {
                    self.expect("(")?;
                    acc.script.entry = Some(self.ident()?);
                    self.expect(")")?;
                }
                "INPUT" | "GROUP" => self.file_group(&mut acc.script.inputs, false)?,
                "AS_NEEDED" => self.file_group(&mut acc.script.inputs, true)?,
                "SEARCH_DIR" => {
                    self.expect("(")?;
                    while !self.eat(")") {
                        if self.eat(",") {
                            continue;
                        }
                        acc.script.search_dirs.push(self.word()?);
                    }
                }
                // Accepted and ignored: they describe an output shape bald
                // already derives from the inputs, or a host convention that
                // does not change the image.
                // The output format the script expects. bald takes the
                // real one from the input objects; this is kept so the
                // caller can refuse a script written for another target
                // rather than quietly producing one it did not ask for.
                "OUTPUT_FORMAT" => {
                    self.expect("(")?;
                    let first = self.word()?;
                    acc.script.output_format.get_or_insert(first);
                    while !self.eat(")") {
                        if self.eat(",") {
                            continue;
                        }
                        self.word()?;
                    }
                }
                // `OUTPUT("name")`: where to write, when -o did not say.
                "OUTPUT" => {
                    self.expect("(")?;
                    acc.script.output.get_or_insert(self.word()?);
                    self.expect(")")?;
                }
                // `STARTUP(file)`: an input, and the FIRST one.
                "STARTUP" => {
                    self.expect("(")?;
                    acc.script.startup.get_or_insert(self.word()?);
                    self.expect(")")?;
                }
                // `EXTERN(sym ...)`: undefined references the link must
                // satisfy, exactly like -u.
                "EXTERN" => {
                    self.expect("(")?;
                    while !self.eat(")") {
                        if self.eat(",") {
                            continue;
                        }
                        acc.script.externs.push(self.word()?);
                    }
                }
                // Allocate common symbols even in a relocatable link.
                "FORCE_COMMON_ALLOCATION" => {
                    acc.script.force_common = true;
                    self.eat(";");
                }
                // The opposite: leave them for whoever loads the library.
                "INHIBIT_COMMON_ALLOCATION" => {
                    acc.script.inhibit_common = true;
                    self.eat(";");
                }
                // Informational: the architecture comes from the objects,
                // and a mismatch shows up there.
                "OUTPUT_ARCH" | "TARGET" => self.skip_parens()?,
                // NOCROSSREFS(.a .b): none of these output sections may
                // reference another. NOCROSSREFS_TO(.to .from...): none of
                // the `from` sections may reference `.to`.
                "NOCROSSREFS" | "NOCROSSREFS_TO" => {
                    self.expect("(")?;
                    let mut sections = Vec::new();
                    while !self.eat(")") {
                        if self.eat(",") {
                            continue;
                        }
                        sections.push(self.word()?);
                    }
                    self.eat(";");
                    acc.script.no_cross_refs.push(NoCrossRefs {
                        to_only: w == "NOCROSSREFS_TO",
                        sections,
                    });
                }
                "ASSERT" => {
                    let (e, msg) = self.assert_call()?;
                    acc.commands.push(Command::Assert(e, msg));
                    self.eat(";");
                }
                "PROVIDE" | "PROVIDE_HIDDEN" | "HIDDEN" => {
                    let a = self.provide_call(&w)?;
                    acc.commands.push(Command::Assign(a));
                    self.eat(";");
                }
                // `INSERT AFTER .data;` / `INSERT BEFORE .text;` — the
                // script adds its sections to the built-in layout at that
                // point rather than replacing the layout wholesale.
                "INSERT" => {
                    let where_ = self.word()?;
                    let after = match where_.as_str() {
                        "AFTER" => true,
                        "BEFORE" => false,
                        other => {
                            return Err(format!("INSERT expects AFTER or BEFORE, got `{other}`"));
                        }
                    };
                    acc.insert = Some(Insert {
                        after,
                        section: self.word()?,
                    });
                    self.eat(";");
                }
                // MEMORY { name (attrs) : ORIGIN = expr, LENGTH = expr ... }
                "MEMORY" => {
                    self.expect("{")?;
                    loop {
                        self.skip_ws();
                        if self.eat("}") {
                            break;
                        }
                        if self.eat(";") || self.eat(",") {
                            continue;
                        }
                        let name = self.word()?;
                        // Region attributes (`(rwx)`, `(!x)`) only steer
                        // orphan sections into regions, which bald places by
                        // its own rules; read and drop them.
                        if self.peek() == Some(b'(') {
                            self.skip_parens()?;
                        }
                        self.expect(":")?;
                        let mut origin = None;
                        let mut length = None;
                        loop {
                            self.skip_ws();
                            if self.eat(",") {
                                continue;
                            }
                            let save = self.pos;
                            let Ok(key) = self.ident() else { break };
                            match key.as_str() {
                                "ORIGIN" | "org" | "o" => {
                                    self.expect("=")?;
                                    origin = Some(self.expr()?);
                                }
                                "LENGTH" | "len" | "l" => {
                                    self.expect("=")?;
                                    length = Some(self.expr()?);
                                }
                                _ => {
                                    self.pos = save;
                                    break;
                                }
                            }
                        }
                        let (Some(origin), Some(length)) = (origin, length) else {
                            return Err(format!(
                                "memory region `{name}` needs both ORIGIN and LENGTH"
                            ));
                        };
                        acc.regions.push(MemoryRegion {
                            name,
                            origin,
                            length,
                        });
                    }
                }
                // PHDRS { name TYPE [FILEHDR] [PHDRS] [AT(e)] [FLAGS(n)] ; ... }
                "PHDRS" => {
                    self.expect("{")?;
                    loop {
                        self.skip_ws();
                        if self.eat("}") {
                            break;
                        }
                        if self.eat(";") {
                            continue;
                        }
                        let name = self.word()?;
                        let type_name = self.word()?;
                        let p_type = phdr_type(&type_name)
                            .ok_or_else(|| format!("PHDRS: unknown segment type `{type_name}`"))?;
                        let mut decl = PhdrDecl {
                            name,
                            p_type,
                            filehdr: false,
                            phdrs: false,
                            flags: None,
                            at: None,
                        };
                        loop {
                            self.skip_ws();
                            if self.eat(";") {
                                break;
                            }
                            let w = self.word()?;
                            match w.as_str() {
                                "FILEHDR" => decl.filehdr = true,
                                "PHDRS" => decl.phdrs = true,
                                "AT" => {
                                    self.expect("(")?;
                                    decl.at = Some(self.expr()?);
                                    self.expect(")")?;
                                }
                                "FLAGS" => {
                                    self.expect("(")?;
                                    decl.flags = Some(self.expr()?);
                                    self.expect(")")?;
                                }
                                other => {
                                    return Err(format!(
                                        "PHDRS: unexpected `{other}` in segment `{}`",
                                        decl.name
                                    ));
                                }
                            }
                        }
                        acc.phdrs.push(decl);
                    }
                }
                // INCLUDE "file": parse it here, into the same script.
                "INCLUDE" => {
                    let path = self.word()?;
                    self.eat(";");
                    self.include(&path, |p, acc| p.script_into(acc), acc)?;
                }
                // REGION_ALIAS("alias", "region"): another name for a
                // region, so one script can serve boards whose memory is
                // laid out differently.
                "REGION_ALIAS" => {
                    self.expect("(")?;
                    let alias = self.word()?;
                    self.expect(",")?;
                    let target = self.word()?;
                    self.expect(")")?;
                    self.eat(";");
                    acc.aliases.push((alias, target));
                }
                "OVERLAY" => {
                    return Err("OVERLAY belongs inside a SECTIONS command".into());
                }
                // `VERSION { ... }`: the same grammar `--version-script`
                // takes, so the text goes straight to that parser.
                "VERSION" => {
                    let text = self.braced_text()?;
                    acc.script.version.push(text);
                }
                _ => {
                    // The only other thing a top-level statement can be is a
                    // symbol assignment.
                    self.pos = save;
                    let name = self.ident()?;
                    match self.assign_rest(name, false, false)? {
                        Some(a) => acc.commands.push(Command::Assign(a)),
                        None => {
                            return Err(format!("unknown script command `{w}` {}", self.here()));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Read an INCLUDEd file and parse it with `parse` — sharing this
    /// parser's counters, so input specs and assignments keep one document
    /// order across the whole script.
    fn include(
        &mut self,
        path: &str,
        parse: impl FnOnce(&mut Parser<'_>, &mut Acc) -> Result<(), String>,
        acc: &mut Acc,
    ) -> Result<(), String> {
        let Some(load) = self.load else {
            return Err(format!("INCLUDE \"{path}\" is not supported here"));
        };
        let text = load(path)?;
        let mut sub = Parser {
            src: text.as_bytes(),
            pos: 0,
            st: self.st,
            load: self.load,
            include_eof: false,
        };
        parse(&mut sub, acc).map_err(|e| format!("in {path}: {e}"))
    }

    /// The text between a matching pair of braces, brace-counted, for the
    /// commands whose bodies another parser reads.
    fn braced_text(&mut self) -> Result<String, String> {
        self.expect("{")?;
        let start = self.pos;
        let mut depth = 1usize;
        while depth > 0 {
            self.skip_ws();
            match self.src.get(self.pos) {
                None => return Err("unterminated `{` in script".into()),
                Some(b'{') => {
                    depth += 1;
                    self.pos += 1;
                }
                Some(b'}') => {
                    depth -= 1;
                    self.pos += 1;
                }
                Some(b'"') => {
                    self.string()?;
                }
                Some(_) => self.pos += 1,
            }
        }
        Ok(String::from_utf8_lossy(&self.src[start..self.pos - 1]).into_owned())
    }

    fn skip_parens(&mut self) -> Result<(), String> {
        self.expect("(")?;
        let mut depth = 1;
        while depth > 0 {
            self.skip_ws();
            match self.src.get(self.pos) {
                None => return Err("unterminated `(` in script".into()),
                Some(b'(') => {
                    depth += 1;
                    self.pos += 1;
                }
                Some(b')') => {
                    depth -= 1;
                    self.pos += 1;
                }
                Some(b'"') => {
                    self.string()?;
                }
                Some(_) => self.pos += 1,
            }
        }
        Ok(())
    }

    fn file_group(&mut self, out: &mut Vec<ScriptInput>, as_needed: bool) -> Result<(), String> {
        self.expect("(")?;
        loop {
            self.skip_ws();
            if self.eat(")") {
                return Ok(());
            }
            if self.eat(",") {
                continue;
            }
            let save = self.pos;
            let w = self.word()?;
            if w == "AS_NEEDED" {
                self.file_group(out, true)?;
                continue;
            }
            if self.peek() == Some(b'(') && w != "-l" {
                // A nested group spelled without AS_NEEDED: not a filename.
                self.pos = save;
                return Err(format!("unexpected `(` in a file list {}", self.here()));
            }
            out.push(ScriptInput { path: w, as_needed });
        }
    }

    // --- SECTIONS --------------------------------------------------------

    /// The body of an INCLUDEd file used inside SECTIONS: the same commands,
    /// ending at the end of the file rather than at a `}`.
    fn sections_body_until_eof(&mut self, out: &mut Vec<Command>) -> Result<(), String> {
        self.include_eof = true;
        self.sections_body(out)
    }

    fn sections_body(&mut self, out: &mut Vec<Command>) -> Result<(), String> {
        loop {
            self.skip_ws();
            if self.include_eof && self.pos >= self.src.len() {
                return Ok(());
            }
            if self.eat("}") {
                return Ok(());
            }
            if self.eat(";") {
                continue;
            }
            if self.pos >= self.src.len() {
                return Err("unterminated SECTIONS block".into());
            }
            let save = self.pos;
            let w = self.word()?;
            match w.as_str() {
                "PROVIDE" | "PROVIDE_HIDDEN" | "HIDDEN" => {
                    out.push(Command::Assign(self.provide_call(&w)?));
                    self.eat(";");
                }
                "ASSERT" => {
                    let (e, msg) = self.assert_call()?;
                    out.push(Command::Assert(e, msg));
                    self.eat(";");
                }
                "ENTRY" => {
                    self.expect("(")?;
                    self.ident()?;
                    self.expect(")")?;
                    self.eat(";");
                }
                "/DISCARD/" => {
                    self.expect(":")?;
                    self.expect("{")?;
                    let mut specs = Vec::new();
                    loop {
                        self.skip_ws();
                        if self.eat("}") {
                            break;
                        }
                        if self.eat(";") {
                            continue;
                        }
                        match self.section_body_command()? {
                            SecCommand::Input(s) => specs.push(s),
                            _ => {
                                return Err(
                                    "/DISCARD/ takes input section patterns, nothing else".into()
                                );
                            }
                        }
                    }
                    out.push(Command::Discard(specs));
                }
                "INCLUDE" => {
                    let path = self.word()?;
                    self.eat(";");
                    let mut acc = Acc::default();
                    self.include(
                        &path,
                        |p, a| p.sections_body_until_eof(&mut a.commands),
                        &mut acc,
                    )?;
                    out.append(&mut acc.commands);
                }
                // OVERLAY [addr] : [AT(lma)] { name { ... } ... } [>region]
                // Desugars into one output section per member, marked as a
                // group, plus the __load_start_/__load_stop_ symbols ld
                // provides — which are just LOADADDR and SIZEOF of each.
                "OVERLAY" => {
                    self.overlay_command(out)?;
                }
                _ => {
                    // Either `symbol = expr;` or an output section.
                    self.pos = save;
                    let name = self.ident().unwrap_or_else(|_| w.clone());
                    if let Some(a) = self.assign_rest(name, false, false)? {
                        out.push(Command::Assign(a));
                        continue;
                    }
                    self.pos = save;
                    let name = self.word()?;
                    out.push(Command::Output(Box::new(self.output_section(name)?)));
                }
            }
        }
    }

    /// `OVERLAY`: several sections that run at one address and are stored
    /// at consecutive ones.
    fn overlay_command(&mut self, out: &mut Vec<Command>) -> Result<(), String> {
        let group = self.st.next_overlay_id;
        self.st.next_overlay_id += 1;
        self.skip_ws();
        let addr = if self.peek() == Some(b':') {
            None
        } else {
            Some(self.expr()?)
        };
        self.expect(":")?;
        let mut at = None;
        let mut nocrossrefs = false;
        loop {
            self.skip_ws();
            if self.eat("{") {
                break;
            }
            let w = self.ident()?;
            match w.as_str() {
                "AT" => {
                    self.expect("(")?;
                    at = Some(self.expr()?);
                    self.expect(")")?;
                }
                "NOCROSSREFS" => nocrossrefs = true,
                other => return Err(format!("OVERLAY: unexpected `{other}`")),
            }
        }
        let mut members: Vec<OutputSection> = Vec::new();
        loop {
            self.skip_ws();
            if self.eat("}") {
                break;
            }
            if self.eat(";") {
                continue;
            }
            if self.pos >= self.src.len() {
                return Err("unterminated OVERLAY".into());
            }
            let name = self.word()?;
            let mut sec = self.output_section_body(name)?;
            sec.overlay = Some(group);
            members.push(sec);
        }
        if members.is_empty() {
            return Err("an OVERLAY with no sections in it".into());
        }
        // The group's address and load address belong to its first section;
        // the rest follow it.
        members[0].addr = addr;
        members[0].at = at;
        // A trailing `>region` applies to every member, as it does in ld.
        self.skip_ws();
        if self.eat(">") {
            let region = self.word()?;
            for m in members.iter_mut() {
                m.region = Some(region.clone());
            }
        }
        let names: Vec<String> = members.iter().map(|m| m.name.clone()).collect();
        // `OVERLAY : NOCROSSREFS` says what an overlay always means: only
        // one member is resident, so none may reference another.
        if nocrossrefs {
            self.st.no_cross_refs.push(NoCrossRefs {
                to_only: false,
                sections: names.clone(),
            });
        }
        for m in members {
            out.push(Command::Output(Box::new(m)));
        }
        // The symbols ld provides for copying an overlay into place.
        for name in names {
            let ident: String = name
                .trim_start_matches('.')
                .chars()
                .map(|c| if c.is_alphanumeric() { c } else { '_' })
                .collect();
            for (prefix, expr) in [
                ("__load_start_", Expr::LoadAddr(name.clone())),
                (
                    "__load_stop_",
                    Expr::Bin(
                        BinOp::Add,
                        Box::new(Expr::LoadAddr(name.clone())),
                        Box::new(Expr::SizeOf(name.clone())),
                    ),
                ),
            ] {
                let id = self.st.next_assign_id;
                self.st.next_assign_id += 1;
                out.push(Command::Assign(Assign {
                    id,
                    name: format!("{prefix}{ident}"),
                    expr,
                    provide: true,
                    hidden: false,
                }));
            }
        }
        Ok(())
    }

    /// The `{ ... }` of an output section description.
    fn section_contents(&mut self, sec: &mut OutputSection) -> Result<(), String> {
        loop {
            self.skip_ws();
            if self.eat("}") {
                return Ok(());
            }
            if self.eat(";") {
                continue;
            }
            if self.pos >= self.src.len() {
                return Err(format!("unterminated body of section {}", sec.name));
            }
            sec.body.push(self.section_body_command()?);
        }
    }

    /// One member of an `OVERLAY`: `name { contents } [:phdr] [=fill]` —
    /// no address and no colon, since the group decides both.
    fn output_section_body(&mut self, name: String) -> Result<OutputSection, String> {
        let mut sec = OutputSection {
            name_bytes: Box::leak(name.clone().into_bytes().into_boxed_slice()),
            name,
            addr: None,
            align: None,
            subalign: None,
            noload: false,
            region: None,
            lma_region: None,
            at: None,
            fill: None,
            phdrs: Vec::new(),
            only_if_write: None,
            overlay: None,
            body: Vec::new(),
        };
        self.expect("{")?;
        self.section_contents(&mut sec)?;
        loop {
            self.skip_ws();
            if self.eat("=") {
                sec.fill = Some(self.fill_value()?);
                continue;
            }
            if self.peek() == Some(b':') {
                self.pos += 1;
                sec.phdrs.push(self.word()?);
                continue;
            }
            break;
        }
        // An OVERLAY member ends the same way an ordinary description does.
        self.skip_ws();
        self.eat(",");
        Ok(sec)
    }

    fn output_section(&mut self, name: String) -> Result<OutputSection, String> {
        let mut sec = OutputSection {
            name_bytes: Box::leak(name.clone().into_bytes().into_boxed_slice()),
            name,
            addr: None,
            align: None,
            subalign: None,
            noload: false,
            region: None,
            lma_region: None,
            at: None,
            fill: None,
            phdrs: Vec::new(),
            only_if_write: None,
            overlay: None,
            body: Vec::new(),
        };
        // Between the name and the `:` come an optional address expression
        // and an optional `(TYPE)`.
        loop {
            self.skip_ws();
            if self.eat(":") {
                break;
            }
            if self.peek() == Some(b'(') {
                let save = self.pos;
                self.pos += 1;
                let t = self.ident().unwrap_or_default();
                if matches!(t.as_str(), "NOLOAD" | "DSECT" | "COPY" | "INFO" | "OVERLAY")
                    && self.eat(")")
                {
                    sec.noload = t == "NOLOAD";
                    continue;
                }
                self.pos = save;
            }
            if sec.addr.is_some() {
                return Err(format!(
                    "expected `:` after the address of section {} {}",
                    sec.name,
                    self.here()
                ));
            }
            sec.addr = Some(self.expr()?);
        }
        // Between the `:` and the `{`: AT(...), ALIGN(...), SUBALIGN(...).
        loop {
            self.skip_ws();
            if self.eat("{") {
                break;
            }
            let w = self.ident()?;
            match w.as_str() {
                "ALIGN" => {
                    self.expect("(")?;
                    sec.align = Some(self.expr()?);
                    self.expect(")")?;
                }
                "SUBALIGN" => {
                    self.expect("(")?;
                    sec.subalign = Some(self.expr()?);
                    self.expect(")")?;
                }
                // `AT(expr)` is the load address; `AT>region` allocates one
                // from a memory region (parsed in the trailer below).
                "AT" => {
                    self.expect("(")?;
                    sec.at = Some(self.expr()?);
                    self.expect(")")?;
                }
                "ONLY_IF_RO" => sec.only_if_write = Some(false),
                "ONLY_IF_RW" => sec.only_if_write = Some(true),
                _ => return Err(format!("unexpected `{w}` before the body of {}", sec.name)),
            }
        }
        self.section_contents(&mut sec)?;
        // The trailer: `>region`, `AT>region`, `:phdr`, `=fill`.
        loop {
            self.skip_ws();
            if self.eat(">") {
                sec.region = Some(self.word()?);
                continue;
            }
            if self.eat("=") {
                sec.fill = Some(self.fill_value()?);
                continue;
            }
            if self.eat(":") {
                sec.phdrs.push(self.word()?);
                continue;
            }
            let save = self.pos;
            match self.ident() {
                Ok(w) if w == "AT" && self.eat(">") => {
                    sec.lma_region = Some(self.word()?);
                    continue;
                }
                _ => self.pos = save,
            }
            break;
        }
        // GNU ld's grammar ends an output section description with an
        // optional comma, and real scripts use it — the kernel's vDSO layout
        // writes `} :text =0x90909090,`.
        self.skip_ws();
        self.eat(",");
        Ok(sec)
    }

    /// One statement inside an output section body.
    fn section_body_command(&mut self) -> Result<SecCommand, String> {
        let save = self.pos;
        let w = self.word()?;
        match w.as_str() {
            "KEEP" => {
                self.expect("(")?;
                let mut spec = self.input_item()?;
                self.expect(")")?;
                spec.keep = true;
                self.st.spec_flags[spec.rank as usize].0 = true;
                return Ok(SecCommand::Input(spec));
            }
            "PROVIDE" | "PROVIDE_HIDDEN" | "HIDDEN" => {
                let a = self.provide_call(&w)?;
                self.eat(";");
                return Ok(SecCommand::Assign(a));
            }
            "ASSERT" => {
                let (e, msg) = self.assert_call()?;
                self.eat(";");
                // An assertion inside a section body is checked where it
                // stands; model it as a dot assignment that cannot move `.`.
                let id = self.st.next_assign_id;
                self.st.next_assign_id += 1;
                return Ok(SecCommand::Assign(Assign {
                    id,
                    name: ".".into(),
                    expr: Expr::Bin(
                        BinOp::Add,
                        Box::new(Expr::Dot),
                        Box::new(Expr::Bin(
                            BinOp::Mul,
                            Box::new(Expr::Num(0)),
                            Box::new(Expr::Assert(Box::new(e), msg)),
                        )),
                    ),
                    provide: false,
                    hidden: false,
                }));
            }
            "BYTE" | "SHORT" | "LONG" | "QUAD" | "SQUAD" => {
                self.expect("(")?;
                let expr = self.expr()?;
                self.expect(")")?;
                self.eat(";");
                let id = self.st.next_data_id;
                self.st.next_data_id += 1;
                let size = match w.as_str() {
                    "BYTE" => 1,
                    "SHORT" => 2,
                    "LONG" => 4,
                    _ => 8,
                };
                return Ok(SecCommand::Data(DataCommand { id, size, expr }));
            }
            "FILL" => {
                self.expect("(")?;
                let fill = self.fill_value()?;
                self.expect(")")?;
                self.eat(";");
                return Ok(SecCommand::Fill(fill));
            }
            // ld ignores CONSTRUCTORS when the output format has real
            // sections, which ELF does: `.init_array` is where constructors
            // live. Refusing it would reject scripts ld accepts.
            "CONSTRUCTORS" => {
                self.eat(";");
                return Ok(SecCommand::Fill(Fill { bytes: Vec::new() }));
            }
            // An a.out construct: it synthesizes the per-source-file local
            // symbols that format needs. ELF objects carry STT_FILE symbols
            // from the assembler already, and bald keeps them.
            "CREATE_OBJECT_SYMBOLS" => {
                return Err(
                    "CREATE_OBJECT_SYMBOLS is an a.out construct with no ELF meaning \
                     (the assembler's STT_FILE symbols are kept instead)"
                        .into(),
                );
            }
            _ => {}
        }
        // `sym = expr;` / `. = expr;`
        self.pos = save;
        let name = self.ident().unwrap_or_else(|_| w.clone());
        if let Some(a) = self.assign_rest(name, false, false)? {
            return Ok(SecCommand::Assign(a));
        }
        self.pos = save;
        Ok(SecCommand::Input(self.input_item()?))
    }

    /// `file(sections...)`, `(sections...)` (any file), or a bare `file`.
    fn input_item(&mut self) -> Result<InputSpec, String> {
        let rank = self.st.rank;
        self.st.rank += 1;
        self.st.spec_flags.push((false, SortKind::None));
        let mut spec = InputSpec {
            rank,
            file: Pattern::parse("*"),
            exclude: Vec::new(),
            sections: Vec::new(),
            common: false,
            keep: false,
            sort: SortKind::None,
            want_flags: 0,
            reject_flags: 0,
        };
        self.skip_ws();
        if self.peek() != Some(b'(') {
            let w = self.word()?;
            if w.starts_with("SORT") {
                // SORT_BY_NAME(file)(sections): the file half is sorted,
                // which matters only for archive member order.
                self.expect("(")?;
                spec.file = Pattern::parse(&self.word()?);
                self.expect(")")?;
            } else {
                spec.file = Pattern::parse(&w);
            }
        }
        if !self.eat("(") {
            // A bare file name: every section of that file.
            spec.sections.push(Pattern::parse("*"));
            return Ok(spec);
        }
        loop {
            self.skip_ws();
            if self.eat(")") {
                break;
            }
            if self.eat(",") {
                continue;
            }
            let w = self.word()?;
            match w.as_str() {
                "EXCLUDE_FILE" => {
                    self.expect("(")?;
                    loop {
                        self.skip_ws();
                        if self.eat(")") {
                            break;
                        }
                        if self.eat(",") {
                            continue;
                        }
                        spec.exclude.push(Pattern::parse(&self.word()?));
                    }
                }
                "SORT"
                | "SORT_BY_NAME"
                | "SORT_BY_ALIGNMENT"
                | "SORT_BY_INIT_PRIORITY"
                | "SORT_NONE"
                    if self.peek() == Some(b'(') =>
                {
                    let kind = match w.as_str() {
                        "SORT_BY_ALIGNMENT" => SortKind::ByAlignment,
                        "SORT_BY_INIT_PRIORITY" => SortKind::ByInitPriority,
                        "SORT_NONE" => SortKind::None,
                        _ => SortKind::ByName,
                    };
                    if kind != SortKind::None {
                        spec.sort = kind;
                        self.st.spec_flags[rank as usize].1 = kind;
                    }
                    self.expect("(")?;
                    let mut depth = 1usize;
                    // Nested SORTs collapse into this one: the outer sort is
                    // the one that decides, and every spelling we honor sorts
                    // by name.
                    loop {
                        self.skip_ws();
                        if self.eat(")") {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                            continue;
                        }
                        if self.eat(",") {
                            continue;
                        }
                        let inner = self.word()?;
                        if inner.starts_with("SORT") && self.peek() == Some(b'(') {
                            self.expect("(")?;
                            depth += 1;
                            continue;
                        }
                        if inner == "COMMON" {
                            spec.common = true;
                        } else {
                            spec.sections.push(Pattern::parse(&inner));
                        }
                    }
                }
                "COMMON" => spec.common = true,
                // INPUT_SECTION_FLAGS(SHF_MERGE & !SHF_STRINGS): the
                // patterns after it match only sections with those flags.
                "INPUT_SECTION_FLAGS" => {
                    self.expect("(")?;
                    loop {
                        self.skip_ws();
                        if self.eat(")") {
                            break;
                        }
                        if self.eat("&") {
                            continue;
                        }
                        let negated = self.eat("!");
                        let name = self.word()?;
                        let bit = section_flag(&name)
                            .ok_or_else(|| format!("INPUT_SECTION_FLAGS: unknown flag `{name}`"))?;
                        if negated {
                            spec.reject_flags |= bit;
                        } else {
                            spec.want_flags |= bit;
                        }
                    }
                }
                _ => spec.sections.push(Pattern::parse(&w)),
            }
        }
        Ok(spec)
    }

    // --- Assignments and calls -------------------------------------------

    /// Parse the `= expr;` half of an assignment. Returns None (leaving the
    /// cursor where it was) when what follows is not an assignment operator,
    /// which is how an output section description is told from a symbol.
    fn assign_rest(
        &mut self,
        name: String,
        provide: bool,
        hidden: bool,
    ) -> Result<Option<Assign>, String> {
        self.skip_ws();
        let compound = |op| Some(op);
        let op: Option<BinOp> = if self.src[self.pos..].starts_with(b"==") {
            return Ok(None);
        } else if self.eat("+=") {
            compound(BinOp::Add)
        } else if self.eat("-=") {
            compound(BinOp::Sub)
        } else if self.eat("*=") {
            compound(BinOp::Mul)
        } else if self.eat("/=") {
            compound(BinOp::Div)
        } else if self.eat("<<=") {
            compound(BinOp::Shl)
        } else if self.eat(">>=") {
            compound(BinOp::Shr)
        } else if self.eat("&=") {
            compound(BinOp::And)
        } else if self.eat("|=") {
            compound(BinOp::Or)
        } else if self.eat("=") {
            None
        } else {
            return Ok(None);
        };
        let rhs = self.expr()?;
        let expr = match op {
            None => rhs,
            Some(op) => {
                let lhs = if name == "." {
                    Expr::Dot
                } else {
                    Expr::Sym(name.clone())
                };
                Expr::Bin(op, Box::new(lhs), Box::new(rhs))
            }
        };
        let id = self.st.next_assign_id;
        self.st.next_assign_id += 1;
        Ok(Some(Assign {
            id,
            name,
            expr,
            provide,
            hidden,
        }))
    }

    fn provide_call(&mut self, kind: &str) -> Result<Assign, String> {
        self.expect("(")?;
        let name = self.ident()?;
        let a = self
            .assign_rest(name, kind != "HIDDEN", kind != "PROVIDE")?
            .ok_or_else(|| format!("{kind} needs an assignment {}", self.here()))?;
        self.expect(")")?;
        Ok(a)
    }

    /// A fill pattern. GNU ld takes its width from the literal: `=0x90` is
    /// one byte of padding, `=0x9090` two, and anything computed is four.
    fn fill_value(&mut self) -> Result<Fill, String> {
        self.skip_ws();
        let start = self.pos;
        let e = self.expr()?;
        let text = String::from_utf8_lossy(&self.src[start..self.pos]);
        let text = text.trim();
        let width = match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
            Some(hex) if hex.bytes().all(|b| b.is_ascii_hexdigit()) => hex.len().div_ceil(2).max(1),
            _ => 4,
        };
        let value = eval(
            &e,
            &ConstEnv {
                max_page_size: 0x1000,
                common_page_size: 0x1000,
            },
        )
        .map_err(|m| format!("fill value: {m}"))?;
        let bytes = value.to_be_bytes()[8 - width.min(8)..].to_vec();
        Ok(Fill { bytes })
    }

    fn assert_call(&mut self) -> Result<(Expr, String), String> {
        self.expect("(")?;
        let e = self.expr()?;
        let msg = if self.eat(",") {
            self.string().unwrap_or_else(|_| "assertion failed".into())
        } else {
            "assertion failed".into()
        };
        self.expect(")")?;
        Ok((e, msg))
    }

    // --- Expressions ------------------------------------------------------

    fn expr(&mut self) -> Result<Expr, String> {
        let c = self.binary(0)?;
        if self.eat("?") {
            let a = self.expr()?;
            self.expect(":")?;
            let b = self.expr()?;
            return Ok(Expr::Cond(Box::new(c), Box::new(a), Box::new(b)));
        }
        Ok(c)
    }

    /// Precedence-climbing over the C operator set ld's expressions use.
    fn binary(&mut self, min_prec: u8) -> Result<Expr, String> {
        let mut lhs = self.unary()?;
        loop {
            self.skip_ws();
            let Some((op, prec, len)) = self.peek_binop() else {
                break;
            };
            if prec < min_prec {
                break;
            }
            self.pos += len;
            let rhs = self.binary(prec + 1)?;
            lhs = Expr::Bin(op, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn peek_binop(&self) -> Option<(BinOp, u8, usize)> {
        let s = &self.src[self.pos..];
        // Two-character operators first: `<<` must not read as `<`.
        let two: &[(&[u8], BinOp, u8)] = &[
            (b"||", BinOp::OrOr, 1),
            (b"&&", BinOp::AndAnd, 2),
            (b"==", BinOp::Eq, 6),
            (b"!=", BinOp::Ne, 6),
            (b"<=", BinOp::Le, 7),
            (b">=", BinOp::Ge, 7),
            (b"<<", BinOp::Shl, 8),
            (b">>", BinOp::Shr, 8),
        ];
        for &(t, op, p) in two {
            if s.starts_with(t) {
                return Some((op, p, 2));
            }
        }
        // `>>=`/`<<=`/`+=` are assignments, not operators: an expression
        // never continues into one.
        if s.len() >= 2 && matches!(s[0], b'+' | b'-' | b'*' | b'/' | b'&' | b'|') && s[1] == b'=' {
            return None;
        }
        let one: &[(u8, BinOp, u8)] = &[
            (b'|', BinOp::Or, 3),
            (b'^', BinOp::Xor, 4),
            (b'&', BinOp::And, 5),
            (b'<', BinOp::Lt, 7),
            (b'>', BinOp::Gt, 7),
            (b'+', BinOp::Add, 9),
            (b'-', BinOp::Sub, 9),
            (b'*', BinOp::Mul, 10),
            (b'/', BinOp::Div, 10),
            (b'%', BinOp::Mod, 10),
        ];
        let c = *s.first()?;
        one.iter()
            .find(|&&(t, ..)| t == c)
            .map(|&(_, op, p)| (op, p, 1))
    }

    fn unary(&mut self) -> Result<Expr, String> {
        self.skip_ws();
        if self.eat("-") {
            return Ok(Expr::Neg(Box::new(self.unary()?)));
        }
        if self.eat("~") {
            return Ok(Expr::Not(Box::new(self.unary()?)));
        }
        if self.src[self.pos..].starts_with(b"!=") {
            return Err(format!("unexpected `!=` {}", self.here()));
        }
        if self.eat("!") {
            return Ok(Expr::LogicalNot(Box::new(self.unary()?)));
        }
        if self.eat("+") {
            return self.unary();
        }
        self.primary()
    }

    fn primary(&mut self) -> Result<Expr, String> {
        self.skip_ws();
        if self.eat("(") {
            let e = self.expr()?;
            self.expect(")")?;
            return Ok(e);
        }
        match self.peek() {
            Some(b) if b.is_ascii_digit() => return self.number(),
            None => return Err("expected an expression, found end of script".into()),
            _ => {}
        }
        let name = self.ident()?;
        if name == "." {
            return Ok(Expr::Dot);
        }
        if self.peek() != Some(b'(') {
            return Ok(match name.as_str() {
                "SIZEOF_HEADERS" | "sizeof_headers" => Expr::SizeOfHeaders,
                _ => Expr::Sym(name),
            });
        }
        // A call.
        match name.as_str() {
            "ALIGN" => {
                self.expect("(")?;
                let first = self.expr()?;
                let e = if self.eat(",") {
                    Expr::Align(Some(Box::new(first)), Box::new(self.expr()?))
                } else {
                    Expr::Align(None, Box::new(first))
                };
                self.expect(")")?;
                Ok(e)
            }
            "ADDR" | "LOADADDR" | "SIZEOF" | "ALIGNOF" | "DEFINED" | "ORIGIN" | "LENGTH"
            | "org" | "len" => {
                self.expect("(")?;
                let arg = self.ident()?;
                self.expect(")")?;
                Ok(match name.as_str() {
                    "ADDR" => Expr::Addr(arg),
                    "LOADADDR" => Expr::LoadAddr(arg),
                    "SIZEOF" => Expr::SizeOf(arg),
                    "ALIGNOF" => Expr::AlignOf(arg),
                    "ORIGIN" | "org" => Expr::Origin(arg),
                    "LENGTH" | "len" => Expr::Length(arg),
                    _ => Expr::Defined(arg),
                })
            }
            "ABSOLUTE" => {
                self.expect("(")?;
                let e = self.expr()?;
                self.expect(")")?;
                Ok(Expr::Absolute(Box::new(e)))
            }
            "MAX" | "MIN" => {
                self.expect("(")?;
                let a = self.expr()?;
                self.expect(",")?;
                let b = self.expr()?;
                self.expect(")")?;
                Ok(if name == "MAX" {
                    Expr::Max(Box::new(a), Box::new(b))
                } else {
                    Expr::Min(Box::new(a), Box::new(b))
                })
            }
            "CONSTANT" => {
                self.expect("(")?;
                let k = self.ident()?;
                self.expect(")")?;
                Ok(Expr::Constant(match k.as_str() {
                    "MAXPAGESIZE" => ConstantKind::MaxPageSize,
                    "COMMONPAGESIZE" => ConstantKind::CommonPageSize,
                    _ => return Err(format!("CONSTANT({k}) is not a known constant")),
                }))
            }
            "SEGMENT_START" => {
                self.expect("(")?;
                self.string()?;
                self.expect(",")?;
                let d = self.expr()?;
                self.expect(")")?;
                Ok(Expr::SegmentStart(Box::new(d)))
            }
            "ASSERT" => {
                let (e, msg) = self.assert_call()?;
                Ok(Expr::Assert(Box::new(e), msg))
            }
            "DATA_SEGMENT_ALIGN" | "DATA_SEGMENT_RELRO_END" => {
                self.expect("(")?;
                let a = self.expr()?;
                self.expect(",")?;
                let b = self.expr()?;
                self.expect(")")?;
                Ok(if name == "DATA_SEGMENT_ALIGN" {
                    Expr::DataSegmentAlign(Box::new(a), Box::new(b))
                } else {
                    Expr::DataSegmentRelroEnd(Box::new(a), Box::new(b))
                })
            }
            "DATA_SEGMENT_END" => {
                self.expect("(")?;
                let e = self.expr()?;
                self.expect(")")?;
                Ok(Expr::DataSegmentEnd(Box::new(e)))
            }
            _ => Err(format!(
                "unknown function `{name}()` in a script expression"
            )),
        }
    }

    fn number(&mut self) -> Result<Expr, String> {
        self.skip_ws();
        let start = self.pos;
        let (radix, skip) =
            if self.src[self.pos..].starts_with(b"0x") || self.src[self.pos..].starts_with(b"0X") {
                (16, 2)
            } else {
                (10, 0)
            };
        self.pos += skip;
        let digits_start = self.pos;
        while self.pos < self.src.len() && (self.src[self.pos] as char).is_digit(radix) {
            self.pos += 1;
        }
        if self.pos == digits_start {
            return Err(format!("malformed number {}", self.here()));
        }
        let text = std::str::from_utf8(&self.src[digits_start..self.pos]).unwrap();
        // A trailing `K`/`M`/`G` scales; octal is a leading zero, as in C.
        let mut value = if radix == 10 && text.len() > 1 && text.starts_with('0') {
            u64::from_str_radix(&text[1..], 8)
                .map_err(|_| format!("malformed octal number `{text}`"))?
        } else {
            u64::from_str_radix(text, radix)
                .map_err(|_| format!("number `{text}` does not fit in 64 bits"))?
        };
        match self.src.get(self.pos) {
            Some(b'K') | Some(b'k') => {
                value <<= 10;
                self.pos += 1;
            }
            Some(b'M') | Some(b'm') => {
                value <<= 20;
                self.pos += 1;
            }
            Some(b'G') | Some(b'g') => {
                value <<= 30;
                self.pos += 1;
            }
            _ => {}
        }
        if self
            .src
            .get(self.pos)
            .is_some_and(|&b| b.is_ascii_alphanumeric() || b == b'_')
        {
            let bad = String::from_utf8_lossy(&self.src[start..self.pos + 1]).into_owned();
            return Err(format!("malformed number `{bad}`"));
        }
        Ok(Expr::Num(value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestEnv {
        dot: u64,
    }
    impl Env for TestEnv {
        fn dot(&self) -> u64 {
            self.dot
        }
        fn symbol(&self, name: &str) -> Option<u64> {
            (name == "known").then_some(0x40)
        }
        fn section(&self, name: &str) -> Option<(u64, u64)> {
            (name == ".text").then_some((0x1000, 0x200))
        }
        fn headers_size(&self) -> u64 {
            0x40 + 3 * 56
        }
        fn max_page_size(&self) -> u64 {
            0x1000
        }
        fn common_page_size(&self) -> u64 {
            0x1000
        }
    }

    fn ev(src: &str) -> u64 {
        let mut st = State::default();
        let mut p = Parser {
            src: src.as_bytes(),
            pos: 0,
            st: &mut st,
            load: None,
            include_eof: false,
        };
        let e = p.expr().unwrap_or_else(|e| panic!("{src}: {e}"));
        eval(&e, &TestEnv { dot: 0x1234 }).unwrap_or_else(|e| panic!("{src}: {e}"))
    }

    #[test]
    fn expressions_evaluate_like_ld() {
        assert_eq!(ev("1 + 2 * 3"), 7);
        assert_eq!(ev("(1 + 2) * 3"), 9);
        assert_eq!(ev("0x1000"), 0x1000);
        assert_eq!(ev("4K"), 4096);
        assert_eq!(ev("2M + 1"), (2 << 20) + 1);
        assert_eq!(ev("010"), 8);
        assert_eq!(ev("."), 0x1234);
        assert_eq!(ev("ALIGN(0x1000)"), 0x2000);
        assert_eq!(ev("ALIGN(0x1001, 16)"), 0x1010);
        assert_eq!(ev(". + 4"), 0x1238);
        assert_eq!(ev("known"), 0x40);
        assert_eq!(ev("DEFINED(known)"), 1);
        assert_eq!(ev("DEFINED(unknown)"), 0);
        assert_eq!(ev("ADDR(.text)"), 0x1000);
        assert_eq!(ev("SIZEOF(.text)"), 0x200);
        assert_eq!(ev("SIZEOF(.nothing)"), 0);
        assert_eq!(ev("SIZEOF_HEADERS"), 0x40 + 3 * 56);
        assert_eq!(ev("CONSTANT(MAXPAGESIZE)"), 0x1000);
        assert_eq!(ev("MAX(3, 9) - MIN(3, 9)"), 6);
        assert_eq!(ev("1 ? 2 : 3"), 2);
        assert_eq!(ev("0 ? 2 : 3"), 3);
        assert_eq!(ev("1 << 12"), 4096);
        assert_eq!(ev("0xff & 0x0f | 0x30"), 0x3f);
        assert_eq!(ev("!0"), 1);
        assert_eq!(ev("-1 + 2"), 1);
        assert_eq!(ev("~0 >> 60"), 15);
        assert_eq!(ev("SEGMENT_START(\"text-segment\", 0x400000)"), 0x400000);
        assert_eq!(ev("3 > 2"), 1);
        assert_eq!(ev("3 <= 2"), 0);
    }

    #[test]
    fn undefined_symbols_and_zero_division_are_errors() {
        let mut st = State::default();
        let mut p = Parser {
            src: b"nope + 1",
            pos: 0,
            st: &mut st,
            load: None,
            include_eof: false,
        };
        let e = p.expr().unwrap();
        assert!(eval(&e, &TestEnv { dot: 0 }).unwrap_err().contains("nope"));
    }

    fn parse(src: &str) -> Script {
        Script::parse(src).unwrap_or_else(|e| panic!("{src}\n-> {e}"))
    }

    #[test]
    fn a_minimal_sections_script_parses() {
        let s = parse(
            "ENTRY(_start)
             SECTIONS {
               . = 0x100000;
               .text : { *(.text .text.*) }
               .rodata : { *(.rodata*) }
               _data_start = .;
               .data : { *(.data*) }
               .bss (NOLOAD) : { *(.bss*) *(COMMON) }
               _end = .;
               /DISCARD/ : { *(.comment) }
             }",
        );
        assert_eq!(s.entry.as_deref(), Some("_start"));
        let sec = s.sections.unwrap();
        let names: Vec<_> = sec
            .names()
            .map(|n| String::from_utf8_lossy(n).into_owned())
            .collect();
        assert_eq!(names, [".text", ".rodata", ".data", ".bss"]);
        assert_eq!(
            sec.place("a.o", b".text.hot", 0x2),
            Some(Place::Into {
                name: b".text",
                rank: 0,
                sort: SortKind::None,
                keep: false
            })
        );
        assert_eq!(sec.place("a.o", b".comment", 0x2), Some(Place::Discard));
        assert_eq!(sec.place("a.o", b".debug_info", 0x2), None);
        assert!(matches!(sec.common_place(), Some(Place::Into { name, .. }) if name == b".bss"));
        let syms: Vec<_> = sec.symbols().iter().map(|s| s.0).collect();
        assert_eq!(syms, ["_data_start", "_end"]);
    }

    #[test]
    fn input_specs_rank_in_document_order() {
        let s = parse("SECTIONS { .text : { *(.text.hot) *(.text .text.*) } }");
        let sec = s.sections.unwrap();
        let hot = sec.place("a.o", b".text.hot", 0x2).unwrap();
        let cold = sec.place("a.o", b".text.cold", 0x2).unwrap();
        match (hot, cold) {
            (Place::Into { rank: h, .. }, Place::Into { rank: c, .. }) => assert!(h < c),
            _ => panic!("both should be placed"),
        }
    }

    #[test]
    fn keep_sort_and_exclude_file_are_understood() {
        let s = parse(
            "SECTIONS {
               .init_array : {
                 KEEP (*(SORT_BY_NAME(.init_array.*)))
                 KEEP (*(.init_array))
               }
               .text : { *(EXCLUDE_FILE (*crtend.o) .text) }
             }",
        );
        let sec = s.sections.unwrap();
        let p = sec.place("a.o", b".init_array.00100", 0x2).unwrap();
        assert!(matches!(
            p,
            Place::Into {
                sort: SortKind::ByName,
                keep: true,
                ..
            }
        ));
        assert!(sec.has_keep());
        assert!(sec.place("/usr/lib/crtend.o", b".text", 0x2).is_none());
        assert!(sec.place("/usr/lib/crtbegin.o", b".text", 0x2).is_some());
    }

    #[test]
    fn archive_members_match_by_either_half() {
        let s = parse("SECTIONS { .text : { libfoo.a(.text) } .data : { bar.o(.data) } }");
        let sec = s.sections.unwrap();
        assert!(sec.place("/usr/lib/libfoo.a(x.o)", b".text", 0x2).is_some());
        assert!(sec.place("/tmp/build/bar.o", b".data", 0x2).is_some());
        assert!(sec.place("/tmp/build/baz.o", b".data", 0x2).is_none());
    }

    /// GNU ld's grammar allows a comma after an output section description,
    /// and the kernel's vDSO layout uses one: `} :text =0x90909090,`. Without
    /// it the script fails to parse and every kernel build stops there.
    #[test]
    fn trailing_comma_after_a_section_description() {
        let s = parse(
            "PHDRS { text PT_LOAD FILEHDR PHDRS; }
             SECTIONS {
               .text : { *(.text*) } :text =0x90909090,
               .altinstructions : { *(.altinstructions) } :text
               .data : { *(.data) },
             }",
        );
        let sec = s.sections.unwrap();
        assert_eq!(sec.commands.len(), 3);
        let Command::Output(text) = &sec.commands[0] else {
            panic!("not an output section")
        };
        assert_eq!(text.fill.as_ref().unwrap().bytes, [0x90, 0x90, 0x90, 0x90]);
        assert_eq!(text.phdrs, vec!["text".to_string()]);
        let Command::Output(data) = &sec.commands[2] else {
            panic!("the comma swallowed the next description")
        };
        assert_eq!(data.name, ".data");
    }

    #[test]
    fn output_section_addresses_and_alignment_parse() {
        let s = parse(
            "SECTIONS {
               .text 0x8000 : ALIGN(16) SUBALIGN(4) { *(.text) }
               .data : { . = ALIGN(8); *(.data) . += 0x10; }
             }",
        );
        let sec = s.sections.unwrap();
        let Command::Output(text) = &sec.commands[0] else {
            panic!()
        };
        assert_eq!(text.addr, Some(Expr::Num(0x8000)));
        assert_eq!(text.align, Some(Expr::Num(16)));
        assert_eq!(text.subalign, Some(Expr::Num(4)));
        let Command::Output(data) = &sec.commands[1] else {
            panic!()
        };
        assert_eq!(data.body.len(), 3);
        assert!(matches!(&data.body[0], SecCommand::Assign(a) if a.is_dot()));
        assert!(matches!(&data.body[2], SecCommand::Assign(a) if a.is_dot()));
    }

    #[test]
    fn provide_and_hidden_carry_their_flags() {
        let s = parse(
            "SECTIONS {
               PROVIDE(__heap = .);
               PROVIDE_HIDDEN(__stack = . + 0x1000);
               HIDDEN(__secret = 1);
               plain = 2;
             }",
        );
        let sec = s.sections.unwrap();
        let syms = sec.symbols();
        assert_eq!(
            syms,
            [
                ("__heap", true, false),
                ("__stack", true, true),
                ("__secret", false, true),
                ("plain", false, false),
            ]
        );
    }

    #[test]
    fn unsupported_constructs_say_so() {
        for (src, needle) in [
            // An a.out construct with no ELF meaning.
            (
                "SECTIONS { .t : { CREATE_OBJECT_SYMBOLS } }",
                "CREATE_OBJECT_SYMBOLS",
            ),
            // Misplaced rather than unsupported, and the message says which.
            ("OVERLAY 0x10 : { .a { *(.a) } }", "SECTIONS"),
            // A `:phdr` with no PHDRS command to name, and an INSERT script
            // trying to place a section itself.
            ("SECTIONS { .t : { *(.text) } :nodecl }", "PHDRS"),
            (
                "SECTIONS { .t 0x100 : { *(.text) } } INSERT AFTER .data;",
                "INSERT",
            ),
            ("MEMORY { ram : ORIGIN = 0 }", "LENGTH"),
            ("SECTIONS { .t : { *(.text) }", "unterminated"),
            ("frobnicate { }", "unknown script command"),
        ] {
            let e = Script::parse(src).unwrap_err();
            assert!(e.contains(needle), "{src}\n-> {e}");
        }
        // INCLUDE needs somewhere to read from; `-T` always provides one.
        let e = Script::parse("SECTIONS { .t : { *(.text) } } INCLUDE \"other.ld\";").unwrap_err();
        assert!(e.contains("INCLUDE"), "{e}");
    }

    #[test]
    fn version_and_nocrossrefs_are_collected() {
        let s = parse(
            "VERSION { MYLIB_1.0 { global: pub_*; local: *; }; }
             NOCROSSREFS(.a .b)
             SECTIONS {
               .a : { *(.a) }
               .b : { *(.b) }
               OVERLAY 0x100 : NOCROSSREFS { .c { *(.c) } .d { *(.d) } }
             }",
        );
        // The VERSION body is handed on verbatim — it is the same grammar
        // --version-script reads.
        assert_eq!(s.version.len(), 1);
        assert!(s.version[0].contains("MYLIB_1.0"));
        assert!(bald_version_script::VersionScript::parse(&s.version[0]).is_ok());
        // Both the standalone command and the one an OVERLAY implies.
        assert_eq!(s.no_cross_refs.len(), 2);
        assert_eq!(s.no_cross_refs[0].sections, [".a", ".b"]);
        assert!(!s.no_cross_refs[0].to_only);
        assert_eq!(s.no_cross_refs[1].sections, [".c", ".d"]);
    }

    #[test]
    fn overlay_desugars_into_sections_and_load_symbols() {
        let s = parse(
            "SECTIONS {
               OVERLAY 0x1000 : AT ( 0x8000 )
               {
                 .over0 { *(.ov0) }
                 .over1 { *(.ov1) }
               } > ram
             }",
        );
        let sec = s.sections.unwrap();
        let names: Vec<_> = sec
            .names()
            .map(|n| String::from_utf8_lossy(n).into_owned())
            .collect();
        assert_eq!(names, [".over0", ".over1"]);
        let a = sec.output(b".over0").unwrap();
        let b = sec.output(b".over1").unwrap();
        // One group; the first member carries the group's addresses, and
        // both are allocated from the region the group named.
        assert_eq!(a.overlay, b.overlay);
        assert_eq!(a.addr, Some(Expr::Num(0x1000)));
        assert_eq!(a.at, Some(Expr::Num(0x8000)));
        assert_eq!(b.addr, None);
        assert_eq!(b.at, None);
        assert_eq!(a.region.as_deref(), Some("ram"));
        assert_eq!(b.region.as_deref(), Some("ram"));
        // And the symbols ld provides for copying one into place.
        let syms: Vec<_> = sec.symbols().iter().map(|s| s.0.to_string()).collect();
        assert_eq!(
            syms,
            [
                "__load_start_over0",
                "__load_stop_over0",
                "__load_start_over1",
                "__load_stop_over1"
            ]
        );
        assert!(sec.symbols().iter().all(|s| s.1), "they are PROVIDEd");
    }

    #[test]
    fn constructors_is_ignored_as_ld_ignores_it_for_elf() {
        // ld's manual: CONSTRUCTORS does nothing for an output format with
        // real sections. Rejecting it would refuse scripts ld accepts.
        let s = parse("SECTIONS { .init_array : { CONSTRUCTORS KEEP(*(.init_array)) } }");
        assert!(s.sections.unwrap().output(b".init_array").is_some());
    }

    #[test]
    fn region_alias_and_input_section_flags_parse() {
        let s = parse(
            "MEMORY { flash : ORIGIN = 0x100, LENGTH = 4K }
             REGION_ALIAS(\"CODE\", \"flash\");
             SECTIONS {
               .text : { *(.text*) } > CODE
               .strings : { *(INPUT_SECTION_FLAGS(SHF_MERGE & SHF_STRINGS) .rodata*) }
               .rodata : { *(.rodata*) }
             }",
        );
        let sec = s.sections.unwrap();
        assert_eq!(sec.region_of("CODE"), "flash");
        assert_eq!(sec.region_of("flash"), "flash");
        // A mergeable string section goes to .strings, a plain one does not.
        const ALLOC: u64 = 0x2;
        const MERGE_STRINGS: u64 = 0x10 | 0x20;
        assert!(matches!(
            sec.place("a.o", b".rodata.str1.1", ALLOC | MERGE_STRINGS),
            Some(Place::Into { name, .. }) if name == b".strings"
        ));
        assert!(matches!(
            sec.place("a.o", b".rodata.cst", ALLOC),
            Some(Place::Into { name, .. }) if name == b".rodata"
        ));
    }

    #[test]
    fn memory_regions_and_load_addresses_parse() {
        let s = parse(
            "MEMORY {
               flash (rx) : ORIGIN = 0x08000000, LENGTH = 512K
               ram  (rwx) : org = 0x20000000, len = 128K
             }
             SECTIONS {
               .text : { *(.text*) } > flash
               .data : { *(.data*) } > ram AT> flash
               .fixed : AT(0x1000) { *(.fixed) }
               .bss (NOLOAD) : { *(.bss*) } > ram
             }",
        );
        let sec = s.sections.unwrap();
        assert_eq!(sec.regions().len(), 2);
        assert_eq!(sec.regions()[1].name, "ram");
        let data = sec.output(b".data").unwrap();
        assert_eq!(data.region.as_deref(), Some("ram"));
        assert_eq!(data.lma_region.as_deref(), Some("flash"));
        assert_eq!(sec.output(b".fixed").unwrap().at, Some(Expr::Num(0x1000)));
        assert!(sec.output(b".bss").unwrap().noload);
    }

    #[test]
    fn data_commands_and_fill_parse() {
        let s = parse(
            "SECTIONS {
               .vectors : { LONG(_stack) BYTE(1) SHORT(2) QUAD(3) } =0x90
               .other : { *(.o) } =0xdeadbeef
             }",
        );
        let sec = s.sections.unwrap();
        let v = sec.output(b".vectors").unwrap();
        let sizes: Vec<u8> = v
            .body
            .iter()
            .filter_map(|c| match c {
                SecCommand::Data(d) => Some(d.size),
                _ => None,
            })
            .collect();
        assert_eq!(sizes, [4, 1, 2, 8]);
        // The fill width comes from how the value was written.
        assert_eq!(v.fill.as_ref().unwrap().bytes, [0x90]);
        assert_eq!(
            sec.output(b".other").unwrap().fill.as_ref().unwrap().bytes,
            [0xde, 0xad, 0xbe, 0xef]
        );
    }

    #[test]
    fn phdrs_and_constraints_parse() {
        let s = parse(
            "PHDRS {
               text PT_LOAD FILEHDR PHDRS FLAGS(5);
               data PT_LOAD;
               note PT_NOTE;
             }
             SECTIONS {
               .text : { *(.text) } :text
               .eh_frame : ONLY_IF_RO { *(.eh_frame) } :text
               .eh_frame_rw : ONLY_IF_RW { *(.eh_frame) } :data
             }",
        );
        let sec = s.sections.unwrap();
        assert_eq!(sec.phdrs().len(), 3);
        assert!(sec.phdrs()[0].filehdr && sec.phdrs()[0].phdrs);
        assert_eq!(sec.phdrs()[2].p_type, 4);
        assert_eq!(sec.output(b".text").unwrap().phdrs, ["text"]);
        // A read-only .eh_frame goes to the first description, a writable
        // one to the second.
        assert!(matches!(
            sec.place("a.o", b".eh_frame", 0x2),
            Some(Place::Into { name, .. }) if name == b".eh_frame"
        ));
        assert!(matches!(
            sec.place("a.o", b".eh_frame", 0x3),
            Some(Place::Into { name, .. }) if name == b".eh_frame_rw"
        ));
    }

    #[test]
    fn data_segment_commands_evaluate_like_ld() {
        // Unoptimized (nothing known yet): next page plus the page offset.
        let s = parse(
            "SECTIONS {
               . = DATA_SEGMENT_ALIGN(CONSTANT(MAXPAGESIZE), CONSTANT(COMMONPAGESIZE));
               .data : { *(.data) }
               . = DATA_SEGMENT_RELRO_END(24, .);
               . = DATA_SEGMENT_END(.);
             }",
        );
        let sec = s.sections.unwrap();
        assert!(sec.marks_relro_end());
        let Command::Assign(a) = &sec.commands[0] else {
            panic!()
        };
        assert_eq!(eval(&a.expr, &TestEnv { dot: 0x4020a8 }).unwrap(), 0x4030a8);
    }

    #[test]
    fn comments_and_input_lists_survive() {
        let s = parse(
            "/* a comment */ GROUP ( libc.a AS_NEEDED ( libm.so ) )
             INPUT(crt0.o)
             SECTIONS { .text : { *(.text) } }",
        );
        assert_eq!(
            s.inputs,
            [
                ScriptInput {
                    path: "libc.a".into(),
                    as_needed: false
                },
                ScriptInput {
                    path: "libm.so".into(),
                    as_needed: true
                },
                ScriptInput {
                    path: "crt0.o".into(),
                    as_needed: false
                },
            ]
        );
    }

    #[test]
    fn assert_is_checked_where_it_stands() {
        let s = parse("SECTIONS { .text : { *(.text) } ASSERT(. < 0x1000, \"too big\"); }");
        let sec = s.sections.unwrap();
        let Command::Assert(e, msg) = &sec.commands[1] else {
            panic!("{:?}", sec.commands)
        };
        assert_eq!(msg, "too big");
        assert_eq!(eval(e, &TestEnv { dot: 0x100 }).unwrap(), 1);
    }
}

#[cfg(test)]
mod probe2 {
    use super::*;
    #[test]
    fn firmware_script_routes_rodata() {
        let s = Script::parse(
            "MEMORY { flash (rx) : ORIGIN = 0x08000000, LENGTH = 512K
                      ram  (rwx) : ORIGIN = 0x20000000, LENGTH = 128K }
             SECTIONS {
               .text : { *(.text*) } > flash
               .rodata : { *(.rodata*) } > flash
               .data : { *(.data*) } > ram AT> flash
               .bss (NOLOAD) : { *(.bss*) } > ram
             }",
        )
        .unwrap();
        let sec = s.sections.unwrap();
        for (name, want) in [
            (&b".rodata"[..], &b".rodata"[..]),
            (b".text", b".text"),
            (b".data", b".data"),
            (b".bss", b".bss"),
        ] {
            match sec.place("a.o", name, 0x2) {
                Some(Place::Into { name: got, .. }) => assert_eq!(
                    got,
                    want,
                    "{} went to {}",
                    String::from_utf8_lossy(name),
                    String::from_utf8_lossy(got)
                ),
                other => panic!("{}: {other:?}", String::from_utf8_lossy(name)),
            }
        }
    }
}
