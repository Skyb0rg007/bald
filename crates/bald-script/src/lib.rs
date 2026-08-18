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
        Expr::Assert(cond, msg) => {
            let v = eval(cond, env)?;
            if v == 0 {
                return Err(msg.clone());
            }
            v
        }
    })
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
    /// `SORT_BY_NAME(...)`: matched sections are ordered by input section
    /// name rather than by input file order.
    pub sort_by_name: bool,
}

impl InputSpec {
    fn matches_file(&self, file: &str) -> bool {
        if self.exclude.iter().any(|p| file_match(p, file)) {
            return false;
        }
        file_match(&self.file, file)
    }

    fn matches_section(&self, sec: &[u8]) -> bool {
        self.sections.iter().any(|p| p.matches(sec))
    }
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
    Output(OutputSection),
    /// `/DISCARD/ : { ... }`
    Discard(Vec<InputSpec>),
    /// `ASSERT(cond, "message");` between output sections.
    Assert(Expr, String),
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
    spec_flags: Vec<(bool, bool)>,
    /// `INSERT AFTER|BEFORE <section>`: with one, the script's output
    /// sections join the linker's own layout at that point; without one, the
    /// script *is* the layout.
    insert: Option<Insert>,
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
        sort_by_name: bool,
        keep: bool,
    },
}

impl Sections {
    /// Which output section an input section belongs to, or None when the
    /// script names nothing that matches it (an orphan, placed by the
    /// linker's own rules).
    pub fn place(&self, file: &str, section: &[u8]) -> Option<Place> {
        for cmd in &self.commands {
            match cmd {
                Command::Discard(specs) => {
                    if specs
                        .iter()
                        .any(|s| s.matches_section(section) && s.matches_file(file))
                    {
                        return Some(Place::Discard);
                    }
                }
                Command::Output(os) => {
                    for c in &os.body {
                        if let SecCommand::Input(spec) = c
                            && spec.matches_section(section)
                            && spec.matches_file(file)
                        {
                            return Some(Place::Into {
                                name: os.name_bytes,
                                rank: spec.rank,
                                sort_by_name: spec.sort_by_name,
                                keep: spec.keep,
                            });
                        }
                    }
                }
                _ => {}
            }
        }
        None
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
                            sort_by_name: false,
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

    /// Are the sections matched by this spec rank sorted by name?
    pub fn sorts(&self, rank: u32) -> bool {
        self.spec_flags
            .get(rank as usize)
            .map(|f| f.1)
            .unwrap_or(false)
    }

    /// The output section description of this name, if the script has one.
    pub fn output(&self, name: &[u8]) -> Option<&OutputSection> {
        self.commands.iter().find_map(|c| match c {
            Command::Output(os) if os.name_bytes == name => Some(os),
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

/// A parsed linker script.
#[derive(Debug, Default)]
pub struct Script {
    /// `ENTRY(symbol)`.
    pub entry: Option<String>,
    /// `INPUT`/`GROUP` file lists, in order.
    pub inputs: Vec<ScriptInput>,
    /// `SEARCH_DIR(...)` paths.
    pub search_dirs: Vec<String>,
    pub sections: Option<Sections>,
}

impl Script {
    pub fn parse(text: &str) -> Result<Script, String> {
        let mut p = Parser {
            src: text.as_bytes(),
            pos: 0,
            rank: 0,
            next_assign_id: 0,
            spec_flags: Vec::new(),
        };
        p.script()
    }
}

// ---------------------------------------------------------------------------
// Scanner + parser
// ---------------------------------------------------------------------------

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
    rank: u32,
    next_assign_id: u32,
    spec_flags: Vec<(bool, bool)>,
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

    fn script(&mut self) -> Result<Script, String> {
        let mut out = Script::default();
        let mut commands: Vec<Command> = Vec::new();
        let mut saw_sections = false;
        let mut insert: Option<Insert> = None;
        while !self.eof() {
            if self.eat(";") {
                continue;
            }
            let save = self.pos;
            let w = self.word()?;
            match w.as_str() {
                "SECTIONS" => {
                    self.expect("{")?;
                    saw_sections = true;
                    self.sections_body(&mut commands)?;
                }
                "ENTRY" => {
                    self.expect("(")?;
                    out.entry = Some(self.ident()?);
                    self.expect(")")?;
                }
                "INPUT" | "GROUP" => self.file_group(&mut out.inputs, false)?,
                "AS_NEEDED" => self.file_group(&mut out.inputs, true)?,
                "SEARCH_DIR" => {
                    self.expect("(")?;
                    while !self.eat(")") {
                        if self.eat(",") {
                            continue;
                        }
                        out.search_dirs.push(self.word()?);
                    }
                }
                // Accepted and ignored: they describe an output shape bald
                // already derives from the inputs, or a host convention that
                // does not change the image.
                "OUTPUT_FORMAT"
                | "OUTPUT_ARCH"
                | "TARGET"
                | "OUTPUT"
                | "STARTUP"
                | "FORCE_COMMON_ALLOCATION"
                | "NOCROSSREFS"
                | "EXTERN"
                | "INPUT_SECTION_FLAGS" => self.skip_parens()?,
                "ASSERT" => {
                    let (e, msg) = self.assert_call()?;
                    commands.push(Command::Assert(e, msg));
                    self.eat(";");
                }
                "PROVIDE" | "PROVIDE_HIDDEN" | "HIDDEN" => {
                    let a = self.provide_call(&w)?;
                    commands.push(Command::Assign(a));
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
                    insert = Some(Insert {
                        after,
                        section: self.word()?,
                    });
                    self.eat(";");
                }
                "MEMORY" | "PHDRS" | "OVERLAY" | "VERSION" | "INCLUDE" | "REGION_ALIAS" => {
                    return Err(format!("{w} is not supported"));
                }
                _ => {
                    // The only other thing a top-level statement can be is a
                    // symbol assignment.
                    self.pos = save;
                    let name = self.ident()?;
                    match self.assign_rest(name, false, false)? {
                        Some(a) => commands.push(Command::Assign(a)),
                        None => {
                            return Err(format!("unknown script command `{w}` {}", self.here()));
                        }
                    }
                }
            }
        }
        if saw_sections {
            out.sections = Some(Sections {
                commands,
                spec_flags: std::mem::take(&mut self.spec_flags),
                insert,
            });
        } else if !commands.is_empty() {
            return Err(
                "symbol assignments outside a SECTIONS command are not supported".to_string(),
            );
        }
        Ok(out)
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

    fn sections_body(&mut self, out: &mut Vec<Command>) -> Result<(), String> {
        loop {
            self.skip_ws();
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
                            SecCommand::Assign(_) => {
                                return Err("assignments inside /DISCARD/ are meaningless".into());
                            }
                        }
                    }
                    out.push(Command::Discard(specs));
                }
                "OVERLAY" => return Err("OVERLAY is not supported".into()),
                _ => {
                    // Either `symbol = expr;` or an output section.
                    self.pos = save;
                    let name = self.ident().unwrap_or(w.clone());
                    if let Some(a) = self.assign_rest(name, false, false)? {
                        out.push(Command::Assign(a));
                        continue;
                    }
                    self.pos = save;
                    let name = self.word()?;
                    out.push(Command::Output(self.output_section(name)?));
                }
            }
        }
    }

    fn output_section(&mut self, name: String) -> Result<OutputSection, String> {
        let mut sec = OutputSection {
            name_bytes: Box::leak(name.clone().into_bytes().into_boxed_slice()),
            name,
            addr: None,
            align: None,
            subalign: None,
            noload: false,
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
                "AT" => {
                    return Err(
                        "AT() load addresses are not supported (every section is loaded \
                         where it is placed)"
                            .into(),
                    );
                }
                _ => return Err(format!("unexpected `{w}` before the body of {}", sec.name)),
            }
        }
        loop {
            self.skip_ws();
            if self.eat("}") {
                break;
            }
            if self.eat(";") {
                continue;
            }
            if self.pos >= self.src.len() {
                return Err(format!("unterminated body of section {}", sec.name));
            }
            sec.body.push(self.section_body_command()?);
        }
        // The trailer: `>region`, `AT>region`, `:phdr`, `=fill`.
        self.skip_ws();
        match self.peek() {
            Some(b'>') => return Err("memory regions (`>REGION`) are not supported".into()),
            Some(b':') => return Err("PHDRS assignments (`:phdr`) are not supported".into()),
            Some(b'=') => return Err("section fill values (`=EXPR`) are not supported".into()),
            _ => {}
        }
        let save = self.pos;
        if let Ok(w) = self.ident()
            && w == "AT"
            && self.peek() == Some(b'>')
        {
            return Err("AT> load regions are not supported".into());
        } else {
            self.pos = save;
        }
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
                self.spec_flags[spec.rank as usize].0 = true;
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
                let id = self.next_assign_id;
                self.next_assign_id += 1;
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
            "BYTE" | "SHORT" | "LONG" | "QUAD" | "SQUAD" | "FILL" => {
                return Err(format!(
                    "the {w}() data command is not supported (bald emits no \
                     script-generated section contents)"
                ));
            }
            "CREATE_OBJECT_SYMBOLS" | "CONSTRUCTORS" => {
                return Err(format!("{w} is not supported"));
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
        let rank = self.rank;
        self.rank += 1;
        self.spec_flags.push((false, false));
        let mut spec = InputSpec {
            rank,
            file: Pattern::parse("*"),
            exclude: Vec::new(),
            sections: Vec::new(),
            common: false,
            keep: false,
            sort_by_name: false,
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
                    if w != "SORT_NONE" {
                        spec.sort_by_name = true;
                        self.spec_flags[rank as usize].1 = true;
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
                "INPUT_SECTION_FLAGS" => {
                    return Err("INPUT_SECTION_FLAGS is not supported".into());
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
        let id = self.next_assign_id;
        self.next_assign_id += 1;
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
            "ADDR" | "LOADADDR" | "SIZEOF" | "ALIGNOF" | "DEFINED" => {
                self.expect("(")?;
                let arg = self.ident()?;
                self.expect(")")?;
                Ok(match name.as_str() {
                    "ADDR" | "LOADADDR" => Expr::Addr(arg),
                    "SIZEOF" => Expr::SizeOf(arg),
                    "ALIGNOF" => Expr::AlignOf(arg),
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
            "DATA_SEGMENT_ALIGN" | "DATA_SEGMENT_RELRO_END" | "DATA_SEGMENT_END" => Err(format!(
                "{name}() is not supported (bald places the data segment and \
                 RELRO region itself)"
            )),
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
        let mut p = Parser {
            src: src.as_bytes(),
            pos: 0,
            rank: 0,
            next_assign_id: 0,
            spec_flags: Vec::new(),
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
        let mut p = Parser {
            src: b"nope + 1",
            pos: 0,
            rank: 0,
            next_assign_id: 0,
            spec_flags: Vec::new(),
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
            sec.place("a.o", b".text.hot"),
            Some(Place::Into {
                name: b".text",
                rank: 0,
                sort_by_name: false,
                keep: false
            })
        );
        assert_eq!(sec.place("a.o", b".comment"), Some(Place::Discard));
        assert_eq!(sec.place("a.o", b".debug_info"), None);
        assert!(matches!(sec.common_place(), Some(Place::Into { name, .. }) if name == b".bss"));
        let syms: Vec<_> = sec.symbols().iter().map(|s| s.0).collect();
        assert_eq!(syms, ["_data_start", "_end"]);
    }

    #[test]
    fn input_specs_rank_in_document_order() {
        let s = parse("SECTIONS { .text : { *(.text.hot) *(.text .text.*) } }");
        let sec = s.sections.unwrap();
        let hot = sec.place("a.o", b".text.hot").unwrap();
        let cold = sec.place("a.o", b".text.cold").unwrap();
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
        let p = sec.place("a.o", b".init_array.00100").unwrap();
        assert!(matches!(
            p,
            Place::Into {
                sort_by_name: true,
                keep: true,
                ..
            }
        ));
        assert!(sec.has_keep());
        assert!(sec.place("/usr/lib/crtend.o", b".text").is_none());
        assert!(sec.place("/usr/lib/crtbegin.o", b".text").is_some());
    }

    #[test]
    fn archive_members_match_by_either_half() {
        let s = parse("SECTIONS { .text : { libfoo.a(.text) } .data : { bar.o(.data) } }");
        let sec = s.sections.unwrap();
        assert!(sec.place("/usr/lib/libfoo.a(x.o)", b".text").is_some());
        assert!(sec.place("/tmp/build/bar.o", b".data").is_some());
        assert!(sec.place("/tmp/build/baz.o", b".data").is_none());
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
            ("MEMORY { ram : ORIGIN = 0, LENGTH = 4K }", "MEMORY"),
            ("PHDRS { text PT_LOAD; }", "PHDRS"),
            ("SECTIONS { .t : AT(0x100) { *(.text) } }", "AT()"),
            ("SECTIONS { .t : { *(.text) } > ram }", "regions"),
            ("SECTIONS { .t : { LONG(0x1234) } }", "LONG()"),
            ("SECTIONS { .t : { *(.text) } :text }", "PHDRS"),
            ("SECTIONS { .t : { *(.text) } = 0x90 }", "fill"),
            (
                "SECTIONS { . = DATA_SEGMENT_ALIGN(1, 1); }",
                "DATA_SEGMENT_ALIGN",
            ),
        ] {
            let e = Script::parse(src).unwrap_err();
            assert!(e.contains(needle), "{src}\n-> {e}");
        }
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
