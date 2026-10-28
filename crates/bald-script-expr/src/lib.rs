use bald_script_env::{BaseEnv, Env};
use bald_script_operators::{BinOp, ConstantKind};

#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
    Num(u64),
    Dot,
    Sym(bald_script_name::Name),
    Neg(Box<Expr>),
    Not(Box<Expr>),
    LogicalNot(Box<Expr>),
    Bin(BinOp, Box<Expr>, Box<Expr>),
    /// A flat left-to-right chain, avoiding recursion for long operator runs.
    Chain(Box<Expr>, Vec<(BinOp, Expr)>),
    Cond(Box<Expr>, Box<Expr>, Box<Expr>),
    /// `ALIGN(align)` (against `.`) or `ALIGN(value, align)`.
    Align(Option<Box<Expr>>, Box<Expr>),
    Addr(bald_script_name::Name),
    LoadAddr(bald_script_name::Name),
    Origin(bald_script_name::Name),
    Length(bald_script_name::Name),
    SizeOf(bald_script_name::Name),
    AlignOf(bald_script_name::Name),
    SizeOfHeaders,
    Defined(bald_script_name::Name),
    Constant(ConstantKind),
    Max(Box<Expr>, Box<Expr>),
    Min(Box<Expr>, Box<Expr>),
    Log2Ceil(Box<Expr>),
    Absolute(Box<Expr>),
    /// `SEGMENT_START("name", default)`: an explicit base or the default.
    SegmentStart(String, Box<Expr>),
    /// `ASSERT(cond, "message")` fails the link when its condition is zero.
    Assert(Box<Expr>, bald_script_name::Name),
    /// DATA_SEGMENT_ALIGN starts a fresh page, preserving the file offset.
    DataSegmentAlign(Box<Expr>, Box<Expr>),
    /// `DATA_SEGMENT_RELRO_END(offset, exp)` records the rounded protection boundary.
    DataSegmentRelroEnd(Box<Expr>, Box<Expr>),
    /// `DATA_SEGMENT_END(exp)`.
    DataSegmentEnd(Box<Expr>),
}

pub mod eval;

/// Evaluate an expression outside output sections, retaining construct diagnostics.
pub fn eval(e: &Expr, env: &dyn Env) -> bald_error::Result<u64> {
    eval::eval_absolute(e, env).map_err(|diagnostic| {
        bald_error::categorize(bald_error::ErrorKind::MalformedInput, diagnostic)
    })
}

/// DATA_SEGMENT commands yield absolute addresses outside output sections.
#[expect(clippy::wildcard_enum_match_arm)]
fn eval_segment(e: &Expr, env: &dyn Env) -> Result<u64, bald_error::Diagnostic> {
    Ok(match e {
        Expr::DataSegmentAlign(max, common) => {
            let max = eval::eval_absolute(max, env)?.max(1);
            let _common = eval::eval_absolute(common, env)?.max(1);
            let dot = env.dot();
            let base = bald_script_operators::data_segment_base(
                dot,
                max,
                env.lld(),
                env.relro_enabled(),
                env.relro_adjustment(),
            );
            env.note_data_segment(base, max);
            base
        }
        Expr::DataSegmentRelroEnd(off, exp) => {
            let (off, exp) = (
                eval::eval_absolute(off, env)?,
                eval::eval_absolute(exp, env)?,
            );
            if env.lld() {
                // lld ignores both operands: `.` to the next maximum page,
                // which its `.relro_padding` reaches first under -z relro.
                let (dot, page) = (env.dot(), env.max_page_size().max(1));
                let end = dot.wrapping_add(page - 1) & !(page - 1);
                env.note_relro_end(dot, end, dot);
                return Ok(end);
            }
            if !env.relro_enabled() {
                return Ok(exp);
            }
            let raw = exp.wrapping_add(off);
            // Match GNU ld >= 2.39: protect the final page on every kernel
            // page size up to DATA_SEGMENT_ALIGN's maximum, not just common.
            let page = env.data_segment_page_size().max(1);
            // BFD and LLD use mask rounding here, even for odd page sizes.
            let end = raw.wrapping_add(page - 1) & !(page - 1);
            env.note_relro_end(raw, end, exp);
            // The region ends `off` bytes into what follows (`.got.plt`'s head).
            end.wrapping_sub(off)
        }
        _ => unreachable!("not a DATA_SEGMENT command"),
    })
}

impl Expr {
    /// The direct subexpressions, in source order.
    #[expect(clippy::wildcard_enum_match_arm)]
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
    pub fn any<'a>(&'a self, pred: &impl Fn(&'a Expr) -> bool) -> bool {
        pred(self) || self.children().any(|e| e.any(pred))
    }

    pub fn section_address_refs<'a>(&'a self, out: &mut Vec<&'a [u8]>) {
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

    /// Whether dot is read directly or through ALIGN/DATA_SEGMENT commands.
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

    /// GNU derives relocation bases from expressions, never numeric addresses.
    #[expect(clippy::wildcard_enum_match_arm)]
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

    /// Whether `ABSOLUTE` explicitly removes the expression's relocation base.
    pub fn has_absolute(&self) -> bool {
        self.any(&|e| matches!(e, Expr::Absolute(_)))
    }

    /// Whether the expression reads a symbol value, including guarded branches.
    pub fn reads_value(&self, name: &[u8]) -> bool {
        self.any(&|e| matches!(e, Expr::Sym(n) if n == name))
    }

    /// Archive demand follows frontend policy: LLD includes value reads
    /// guarded by DEFINED, while GNU leaves those guards lazy.
    #[expect(clippy::wildcard_enum_match_arm)]
    pub fn extraction_refs<'a>(&'a self, out: &mut Vec<&'a [u8]>, lld: bool) {
        if !lld {
            return self.value_refs(out);
        }
        match self {
            Expr::Sym(name) => out.push(name),
            _ => {
                for child in self.children() {
                    child.extraction_refs(out, true);
                }
            }
        }
    }

    /// PROVIDE value references, excluding DEFINED queries and guarded reads.
    pub fn value_refs<'a>(&'a self, out: &mut Vec<&'a [u8]>) {
        self.guarded_refs(out, &mut Vec::new());
    }

    #[expect(clippy::wildcard_enum_match_arm)]
    fn guarded_refs<'a>(&'a self, out: &mut Vec<&'a [u8]>, defined: &mut Vec<&'a [u8]>) {
        match self {
            Expr::Sym(n) if !defined.contains(&n.as_bytes()) => out.push(n),
            Expr::Cond(c, a, b) => {
                c.guarded_refs(out, defined);
                let (guard, then, other) = match &**c {
                    Expr::Defined(n) => (Some(n.as_bytes()), a, b),
                    Expr::LogicalNot(e) => match &**e {
                        Expr::Defined(n) => (Some(n.as_bytes()), b, a),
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
    #[expect(clippy::wildcard_enum_match_arm)]
    pub fn symbol_refs<'a>(&'a self, out: &mut Vec<&'a [u8]>) {
        match self {
            Expr::Sym(n) | Expr::Defined(n) => out.push(n),
            _ => {
                for child in self.children() {
                    child.symbol_refs(out);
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
    /// Document-order key for the body-dot values recorded by binning.
    pub id: AssignId,
    /// The assigned name; `.` means the location counter.
    pub name: bald_script_name::Name,
    pub expr: Expr,
    /// PROVIDE defines a referenced symbol only if it has no definition.
    pub provide: bool,
    /// A generated GNU OVERLAY boundary, subordinate to user definitions.
    pub overlay_boundary: bool,
    /// `HIDDEN`/`PROVIDE_HIDDEN`: STV_HIDDEN, not exported.
    pub hidden: bool,
}

impl Assign {
    /// GNU default-script empty-section dot markers keep nothing.
    #[expect(clippy::wildcard_enum_match_arm)]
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

/// Expression environment for constants and page sizes before layout.
pub struct ConstEnv {
    pub lld: bool,
    pub max_page_size: u64,
    pub common_page_size: u64,
}

impl BaseEnv for ConstEnv {
    fn lld(&self) -> bool {
        self.lld
    }
    fn dot(&self) -> u64 {
        0
    }
    fn symbol(&self, _: &[u8]) -> Option<u64> {
        None
    }
    fn section(&self, _: &[u8]) -> Option<(u64, u64)> {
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
