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
    /// A left-to-right run of binary operators, `((a op b) op c) ...`. The
    /// parser keeps a run of three or more operands flat, so a script's
    /// 100000-term sum neither nests nor recurses that deep anywhere.
    Chain(Box<Expr>, Vec<(BinOp, Expr)>),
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
    /// `LOG2CEIL(expr)`: the base-2 logarithm rounded up, with 0 and 1 both
    /// giving 0.
    Log2Ceil(Box<Expr>),
    /// `ABSOLUTE(expr)`. Every value this evaluator produces is already
    /// absolute, so it only guards the expression from relocation.
    Absolute(Box<Expr>),
    /// `SEGMENT_START("name", default)`: what `-Tname=` (`-Ttext-segment=`
    /// for "text-segment") said, else the default.
    SegmentStart(String, Box<Expr>),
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

/// A section name from a script, or the identity of an actual output section.
/// Live output descriptions can share a name without sharing a relocation base.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum SectionRef {
    /// Rejected output descriptions have the undefined section as their base.
    Undefined,
    Name(String),
    Output(u32),
}
impl From<&str> for SectionRef {
    fn from(name: &str) -> Self {
        Self::Name(name.to_owned())
    }
}
impl From<String> for SectionRef {
    fn from(name: String) -> Self {
        Self::Name(name)
    }
}

/// What an evaluator needs to answer about the link in progress.
pub trait Env {
    /// Restore every state mutation made by the note_data/relro hooks. A
    /// speculative retained evaluation must roll back on both hit and miss.
    fn effect_checkpoint(&self) -> Option<Box<dyn FnOnce() + '_>> {
        None
    }

    /// The location counter's current value.
    fn dot(&self) -> u64;
    /// A symbol's value, if it has one yet.
    fn symbol(&self, name: &str) -> Option<u64>;
    /// The output section a symbol's value is an offset into, or None for an
    /// absolute symbol. What a name means in an expression depends on it:
    /// inside a section, an absolute symbol reads as a plain number.
    fn symbol_section(&self, _name: &str) -> Option<SectionRef> {
        None
    }
    /// `LD_FEATURE("SANE_EXPR")`: numbers outside sections are plain numbers
    /// too, not absolute addresses.
    fn sane_expr(&self) -> bool {
        false
    }
    /// `DEFINED(name)`: whether the name has a definition at this point of
    /// this pass — a script's own symbol counts only below its assignment.
    fn defined(&self, name: &str) -> bool {
        self.symbol(name).is_some()
    }
    /// An output section's address and size, if it has been placed.
    fn section(&self, name: &str) -> Option<(u64, u64)>;
    /// Resolve a script name to the section whose relocation base it denotes.
    fn section_identity(&self, name: &str) -> SectionRef {
        name.into()
    }
    fn section_ref(&self, section: &SectionRef) -> Option<(u64, u64)> {
        match section {
            SectionRef::Name(name) => self.section(name),
            SectionRef::Output(_) => None,
            SectionRef::Undefined => Some((0, 0)),
        }
    }
    /// Whether an output section of this name exists at all. A walk that
    /// answers a section it has not reached yet from the previous pass
    /// cannot tell a typo from a forward reference by `section` alone; ld
    /// calls a name that is neither an undefined section, but only once
    /// it evaluates the `ADDR`, `SIZEOF` or the like that names it: an
    /// untaken `?:` arm or an unused `PROVIDE` may name anything.
    fn section_exists(&self, _name: &str) -> bool {
        true
    }
    /// An output section's load address, if it has been placed.
    fn section_lma(&self, name: &str) -> Option<u64> {
        self.section(name).map(|(addr, _)| addr)
    }
    /// A memory region's origin and length.
    fn region(&self, _name: &str) -> Option<(u64, u64)> {
        None
    }
    /// Record where `DATA_SEGMENT_RELRO_END` put the end of the RELRO region
    /// (evaluation is otherwise pure): `raw` where its contents end, `rounded`
    /// after the page round-up. Feeding the rounded length back into
    /// `DATA_SEGMENT_ALIGN` would keep the padding the alignment removes.
    fn note_relro_end(&self, _raw: u64, _rounded: u64) {}
    /// Record where `DATA_SEGMENT_ALIGN` started the data segment.
    fn note_data_segment(&self, _addr: u64, _max_page: u64) {}
    fn data_segment_page_size(&self) -> u64 {
        self.max_page_size()
    }
    /// How long the RELRO region turned out to be on the previous pass,
    /// and the largest alignment of a section in it.
    /// With it, `DATA_SEGMENT_ALIGN` can start the data segment so the
    /// region ends exactly on a page boundary, which is the whole point of
    /// the command and what saves the padding ld's output does not have.
    fn relro_len(&self) -> Option<(u64, u64)> {
        None
    }
    /// False under GNU ld's `-z norelro`: `DATA_SEGMENT_RELRO_END` is `exp`.
    fn relro_enabled(&self) -> bool {
        true
    }
    /// A false `ASSERT`. Returning true (the default) makes it the error it
    /// reads as; a caller that is still iterating towards final addresses
    /// records the message instead and answers false.
    fn note_assert(&self, _msg: &str) -> bool {
        true
    }
    /// Whether a name the script itself assigns LATER may read as zero now.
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
    /// The address the command line gave a segment, which
    /// `SEGMENT_START(name, ...)` reads instead of its default.
    fn segment_start(&self, _name: &str) -> Option<u64> {
        None
    }
    /// An output section's alignment, if it has been placed.
    fn section_align(&self, name: &str) -> Option<u64> {
        self.section(name).map(|_| 1)
    }
}

pub mod eval;

use bald_arithmetic::wrapping_align_up_pow2 as align_up;

/// Evaluate an expression outside every output section: the address it
/// yields. Errors name the script construct that failed, not the
/// arithmetic: a script author needs to know *which* symbol was undefined.
pub fn eval(e: &Expr, env: &dyn Env) -> bald_error::Result<u64> {
    eval::eval_absolute(e, env).map_err(|diagnostic| {
        bald_error::categorize(bald_error::ErrorKind::MalformedInput, diagnostic)
    })
}

/// `DATA_SEGMENT_ALIGN` and `DATA_SEGMENT_RELRO_END`, which only make sense
/// outside every section and yield absolute addresses.
fn eval_segment(e: &Expr, env: &dyn Env) -> Result<u64, bald_error::Diagnostic> {
    Ok(match e {
        Expr::DataSegmentAlign(max, common) => {
            let max = eval::eval_absolute(max, env)?.max(1);
            let _common = eval::eval_absolute(common, env)?.max(1);
            let dot = env.dot();
            let base = match env.relro_len() {
                // The region's length is known from the last pass: start the
                // data segment on a fresh page, then push it just far enough
                // that the region ends flush against a page boundary.
                // Rounded down to the region's largest alignment, so the
                // sections inside lie exactly as they did, and the length
                // holds: ld moves each section back by a multiple of its
                // alignment for the same reason. Pushed by an amount the
                // alignment absorbs, the region would creep a few bytes a
                // pass until it spilled onto the next page, and back.
                Some((len, align)) => {
                    let start = align_up(dot, max);
                    let flush = start + (max - (start.wrapping_add(len) & (max - 1))) % max;
                    start + ((flush - start) & !(align.clamp(1, max) - 1))
                }
                // Nothing known yet: ld's plain form keeps the page offset,
                // so the file offset does not move.
                None => align_up(dot, max) + (dot & (max - 1)),
            };
            env.note_data_segment(base, max);
            base
        }
        Expr::DataSegmentRelroEnd(off, exp) => {
            let (off, exp) = (
                eval::eval_absolute(off, env)?,
                eval::eval_absolute(exp, env)?,
            );
            if !env.relro_enabled() {
                return Ok(exp);
            }
            let raw = exp.wrapping_add(off);
            // Match GNU ld >= 2.39: protect the final page on every kernel
            // page size up to DATA_SEGMENT_ALIGN's maximum, not just common.
            let end = align_up(raw, env.data_segment_page_size().max(1));
            env.note_relro_end(raw, end);
            // The region ends `off` bytes into what follows (`.got.plt`'s head).
            end.wrapping_sub(off)
        }
        _ => unreachable!("not a DATA_SEGMENT command"),
    })
}

impl Expr {
    /// The direct subexpressions, in source order.
    fn children(&self) -> impl Iterator<Item = &Expr> {
        let (a, b, c): (Option<&Expr>, Option<&Expr>, Option<&Expr>) = match self {
            Expr::Neg(a)
            | Expr::Not(a)
            | Expr::LogicalNot(a)
            | Expr::Absolute(a)
            | Expr::Log2Ceil(a)
            | Expr::SegmentStart(_, a)
            | Expr::Assert(a, _)
            | Expr::DataSegmentEnd(a)
            | Expr::Chain(a, _) => (Some(a), None, None),
            Expr::Bin(_, a, b)
            | Expr::Max(a, b)
            | Expr::Min(a, b)
            | Expr::DataSegmentAlign(a, b)
            | Expr::DataSegmentRelroEnd(a, b) => (Some(a), Some(b), None),
            Expr::Cond(c, a, b) => (Some(c), Some(a), Some(b)),
            Expr::Align(v, a) => (v.as_deref(), Some(a), None),
            _ => (None, None, None),
        };
        let rest: &[(BinOp, Expr)] = match self {
            Expr::Chain(_, rest) => rest,
            _ => &[],
        };
        a.into_iter()
            .chain(b)
            .chain(c)
            .chain(rest.iter().map(|(_, e)| e))
    }

    /// Does this expression or any subexpression satisfy `pred`?
    fn any(&self, pred: &impl Fn(&Expr) -> bool) -> bool {
        pred(self) || self.children().any(|e| e.any(pred))
    }

    pub fn section_address_refs<'a>(&'a self, out: &mut Vec<&'a str>) {
        if let Expr::Addr(name) | Expr::LoadAddr(name) = self {
            out.push(name);
        }
        for child in self.children() {
            child.section_address_refs(out);
        }
    }

    /// Does this expression read `SIZEOF_HEADERS`?
    pub fn reads_headers_size(&self) -> bool {
        self.any(&|e| matches!(e, Expr::SizeOfHeaders))
    }

    /// Does this expression read the location counter, directly or through
    /// `ALIGN(n)` and the `DATA_SEGMENT` commands?
    pub fn reads_dot(&self) -> bool {
        self.any(&|e| {
            matches!(
                e,
                Expr::Dot
                    | Expr::Align(None, _)
                    | Expr::DataSegmentAlign(..)
                    | Expr::DataSegmentRelroEnd(..)
                    | Expr::DataSegmentEnd(_)
            )
        })
    }

    /// Does this expression contain a `DATA_SEGMENT_RELRO_END`?
    pub fn marks_relro_end(&self) -> bool {
        self.any(&|e| matches!(e, Expr::DataSegmentRelroEnd(..)))
    }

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
            // `ALIGN(n)` with no value aligns the location counter.
            Expr::Align(None, _) => true,
            _ => self.children().any(Expr::is_place_relative),
        }
    }

    /// Does this expression contain an `ABSOLUTE(...)`? A symbol assigned
    /// one is absolute, whatever its value happens to fall inside — that is
    /// what the function is for, and it is how the kernel's
    /// `init_per_cpu__x = ABSOLUTE(x) + __per_cpu_load` stays absolute.
    pub fn has_absolute(&self) -> bool {
        self.any(&|e| matches!(e, Expr::Absolute(_)))
    }

    /// Whether the expression reads a symbol value, including guarded branches.
    pub fn reads_value(&self, name: &str) -> bool {
        self.any(&|e| matches!(e, Expr::Sym(n) if n == name))
    }

    /// Symbol names this expression reads.
    pub fn symbol_refs<'a>(&'a self, out: &mut Vec<&'a str>) {
        self.collect_refs(out);
    }

    /// Symbol names whose value this expression reads: [`Self::symbol_refs`]
    /// without the names only `DEFINED()` asks about, which ld does not
    /// count as a reference that takes up a `PROVIDE`. Nor does the read in
    /// `DEFINED(p) ? p : 0`: that branch runs only once `p` is defined.
    pub fn value_refs<'a>(&'a self, out: &mut Vec<&'a str>) {
        self.guarded_refs(out, &mut Vec::new());
    }

    fn guarded_refs<'a>(&'a self, out: &mut Vec<&'a str>, defined: &mut Vec<&'a str>) {
        match self {
            Expr::Sym(n) if !defined.contains(&n.as_str()) => out.push(n),
            Expr::Cond(c, a, b) => {
                c.guarded_refs(out, defined);
                let (guard, then, other) = match &**c {
                    Expr::Defined(n) => (Some(n.as_str()), a, b),
                    Expr::LogicalNot(e) => match &**e {
                        Expr::Defined(n) => (Some(n.as_str()), b, a),
                        _ => (None, a, b),
                    },
                    _ => (None, a, b),
                };
                defined.extend(guard);
                then.guarded_refs(out, defined);
                if guard.is_some() {
                    defined.pop();
                }
                other.guarded_refs(out, defined);
            }
            _ => {
                for child in self.children() {
                    child.guarded_refs(out, defined);
                }
            }
        }
    }

    /// Walk both branches and retain reference order, including duplicates.
    fn collect_refs<'a>(&'a self, out: &mut Vec<&'a str>) {
        match self {
            Expr::Sym(n) | Expr::Defined(n) => out.push(n),
            _ => {
                for child in self.children() {
                    child.collect_refs(out);
                }
            }
        }
    }
}

bald_id::define_u32_id! {
    /// Identity of one assignment in linker-script document order.
    pub struct AssignId;
}

bald_id::define_u32_id! {
    /// Identity of one data command in linker-script document order.
    pub struct DataCommandId;
}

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
    /// Explicit empty section markers retained by GNU ld. Like ld's
    /// `exp_fold_tree_1`, `. = 0` and `. = ALIGN(. != 0 ? x : 1)` (the
    /// default scripts' `.ldata`/`.lbss` tails) keep nothing.
    pub fn is_dot_marker(&self) -> bool {
        self.is_dot()
            && !match &self.expr {
                Expr::Num(0) => true,
                Expr::Bin(BinOp::Add, left, _) => **left == Expr::Dot,
                Expr::Align(None, align) => matches!(
                    &**align,
                    Expr::Cond(test, _, otherwise)
                        if **otherwise == Expr::Num(1)
                            && matches!(&**test, Expr::Bin(BinOp::Ne, l, r)
                                if **l == Expr::Dot && **r == Expr::Num(0))
                ),
                _ => false,
            }
    }

    pub fn is_dot(&self) -> bool {
        self.name == "."
    }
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
