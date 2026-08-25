//! Command-line argument parsing.
//!
//! We accept the subset of GNU ld's interface that compilers actually pass,
//! ignoring flags that are no-ops for a static x86-64 link so that
//! `cc -fuse-ld=bald`-style invocations have a chance of working as the
//! feature set grows.

use anyhow::{Context, Result, bail};
use bald_elf::{
    DF_1_GLOBAL, DF_1_INITFIRST, DF_1_INTERPOSE, DF_1_LOADFLTR, DF_1_NODEFLIB, DF_1_NODELETE,
    DF_1_NODUMP, DF_1_NOOPEN, DF_1_ORIGIN, DF_ORIGIN,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Warnings issued so far. `--fatal-warnings` turns a non-zero count into a
/// failed link, which only works if every warning goes through one place —
/// so they do, including the ones the parallel phases raise.
static WARNINGS: AtomicU64 = AtomicU64::new(0);

/// Report something the link survived. Prefer this over `eprintln!`: a
/// warning nobody counted cannot be made fatal.
pub fn warn(what: std::fmt::Arguments) {
    // -w/--no-warnings: not shown, and not counted either — a warning the
    // link line asked not to hear about cannot be what --fatal-warnings
    // fails on.
    if QUIET.load(Ordering::Relaxed) {
        return;
    }
    WARNINGS.fetch_add(1, Ordering::Relaxed);
    eprintln!("bald: warning: {what}");
}

static QUIET: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// `-w`/`--no-warnings`: stop displaying (and counting) warnings.
pub fn silence_warnings() {
    QUIET.store(true, Ordering::Relaxed);
}

/// How many warnings the link has issued.
pub fn warnings() -> u64 {
    WARNINGS.load(Ordering::Relaxed)
}

/// `--error-limit`: how many messages of a list to print before saying how
/// many more there were. Zero means all of them, as it does in lld.
static ERROR_LIMIT: AtomicU64 = AtomicU64::new(20);

pub fn set_error_limit(limit: usize) {
    ERROR_LIMIT.store(limit as u64, Ordering::Relaxed);
}

/// Trim a list of diagnostics to the limit, adding the line that says what
/// was left out. A build reading the first error does not want the other
/// four thousand, and a build that does can ask with `--error-limit=0`.
pub fn apply_error_limit(mut messages: Vec<String>) -> Vec<String> {
    let limit = ERROR_LIMIT.load(Ordering::Relaxed) as usize;
    if limit == 0 || messages.len() <= limit {
        return messages;
    }
    let dropped = messages.len() - limit;
    messages.truncate(limit);
    messages.push(format!(
        "too many errors emitted, stopping now (use --error-limit=0 to see all {dropped} more)"
    ));
    messages
}

/// `--reverse-sections` / `--shuffle-sections[=SEED]`: how to disturb the
/// order of input sections inside their output section. A debugging aid —
/// code that depends on an order nothing promised shows up as a program that
/// behaves differently when the order changes.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum SectionOrder {
    /// The order the inputs were given in. The default, and the only one
    /// that is reproducible by construction.
    #[default]
    Input,
    Reverse,
    /// Shuffled deterministically from this seed, so a link that misbehaves
    /// under one shuffle can be run again exactly.
    Shuffle(u64),
}

/// One `--compress-sections` rule: the glob and what to do with what it
/// matches.
fn parse_compress_rule(text: &str) -> Result<(String, DebugCompress)> {
    let (glob, scheme) = text
        .rsplit_once('=')
        .with_context(|| format!("--compress-sections={text}: expected <glob>=<scheme>"))?;
    // lld takes a `:level` suffix; bald compresses at one level, chosen so
    // the stream is deterministic, and says so rather than pretending to
    // honour a number.
    let (scheme, level) = match scheme.split_once(':') {
        Some((s, l)) => (s, Some(l)),
        None => (scheme, None),
    };
    if let Some(l) = level {
        warn(format_args!(
            "--compress-sections: level {l} ignored, bald compresses at one level"
        ));
    }
    let scheme = match scheme {
        "zlib" => DebugCompress::Zlib,
        "zstd" => DebugCompress::Zstd,
        "none" => DebugCompress::None,
        other => bail!("--compress-sections: unknown scheme `{other}`"),
    };
    Ok((glob.to_string(), scheme))
}

/// `-N`/`-n`: the old a.out "magic" layouts, still how a boot image or a
/// standalone binary asks for one compact segment instead of page-separated
/// text and data.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Magic {
    /// Page-aligned segments, one per permission class. The default.
    #[default]
    Normal,
    /// `-n`/`--nmagic`: one segment, but data still starts on a page.
    NMagic,
    /// `-N`/`--omagic`: one segment, nothing page-aligned inside it.
    OMagic,
}

/// `--orphan-handling`: what to do about an output section a linker script
/// never named.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum OrphanHandling {
    /// Place it by the ordinary rules, silently. ld's default and bald's.
    #[default]
    Place,
    /// Place it, but say so — how a kernel build notices a section its
    /// script does not account for.
    Warn,
    /// Refuse the link.
    Error,
    /// `discard`: drop it, as `/DISCARD/` would.
    Discard,
}

/// What an undefined reference does to the link.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum UndefAction {
    /// The link fails and writes nothing, which is the default.
    #[default]
    Fail,
    /// `--warn-unresolved-symbols`: a warning, and the output is written
    /// with the reference left at zero.
    Warn,
    /// `--noinhibit-exec`: reported as the error it is, but the output is
    /// kept and the link succeeds — for the case where a partly-wrong
    /// executable is more use than none.
    ReportOnly,
}

/// A positional input: an object/archive path, or a -l library reference.
/// Order is preserved — it determines symbol resolution precedence.
pub enum InputKind {
    /// A directly named input file. Borrowed from the leaked command line —
    /// on a many-object link these are thousands of paths, and owning them
    /// meant an allocation (and a UTF-8 revalidation per use) each. Kept as
    /// `str` so it doubles as the object's display name without conversion.
    File(&'static str),
    Lib(String),
    /// `-framework Foo`: resolved to `Foo.framework/Foo` (or its `.tbd` stub)
    /// under the framework search paths. Positional like `-l`, and for the
    /// same reason — which definition wins depends on where it appears.
    Framework(String),
}

pub struct Input {
    pub kind: InputKind,
    /// A plain positional file token from the expanded command line. Inputs
    /// synthesized by scripts or special options stay false, which keeps the
    /// rename-tolerant cache identity deliberately narrow.
    pub direct: bool,
    /// --as-needed was in effect: a resulting shared object is recorded as
    /// DT_NEEDED only if the link actually binds to one of its symbols.
    pub as_needed: bool,
    /// --whole-archive was in effect: every member of a resulting archive is
    /// pulled into the link unconditionally, not just on-demand.
    pub whole_archive: bool,
    /// `-weak_framework` / `-weak_library` / `-weak-l`: the dependency may be
    /// missing at runtime, so it is recorded as LC_LOAD_WEAK_DYLIB and every
    /// symbol taken from it is a weak import.
    pub weak: bool,
    /// `--start-lib` was in effect: this object is linked in only if it
    /// resolves something, exactly as an archive member would be.
    pub lazy: bool,
    /// `-b binary` was in effect: this input is a data file to embed, not
    /// an object to link — its bytes become a `.data` section with the
    /// `_binary_*_start`/`_end`/`_size` symbols around them.
    pub binary: bool,
    /// -Bstatic (a.k.a. -dn/-non_shared) was in effect: resolve this -l against
    /// lib<name>.a only, ignoring any lib<name>.so. Positional, toggled off by
    /// -Bdynamic. Compiler drivers (notably rustc) bracket their static rlibs
    /// this way while leaving system libraries dynamic.
    pub link_static: bool,
}

/// The .note.gnu.build-id descriptor to emit.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum BuildId {
    /// A content hash of the output, this many bytes (sha1 => 20, md5/uuid
    /// => 16). bald's hash is non-cryptographic — a build-id need only be a
    /// stable, well-distributed identifier — so the style just sets the length.
    Hash(usize),
    /// An explicit descriptor supplied as `--build-id=0x<hex>`, emitted
    /// verbatim (for reproducible builds that pin the id).
    Hex(Vec<u8>),
}

/// Output debug-section compression, from `--compress-debug-sections`.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub enum DebugCompress {
    /// Leave `.debug_*` sections uncompressed (the default, and the fallback
    /// for `=none` and unsupported algorithms).
    #[default]
    None,
    /// `SHF_COMPRESSED` with `ELFCOMPRESS_ZLIB` (`=zlib`, or the bare flag).
    Zlib,
    /// `SHF_COMPRESSED` with `ELFCOMPRESS_ZSTD` (`=zstd`).
    Zstd,
}

impl BuildId {
    /// Descriptor length in bytes.
    pub fn len(&self) -> usize {
        match self {
            BuildId::Hash(n) => *n,
            BuildId::Hex(b) => b.len(),
        }
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Parse the argument of `--build-id=<style>`.
/// `-b <format>`: `binary` embeds the following files; the ELF names this
/// linker already reads are accepted; anything else is refused.
fn check_input_format(name: &str) -> Result<bool> {
    match name {
        "binary" => Ok(true),
        "default"
        | "elf32-i386"
        | "elf64-x86-64"
        | "elf64-littleaarch64"
        | "elf64-littleriscv"
        | "elf64-x86-64-freebsd" => Ok(false),
        other => bail!("-b {other}: unsupported input format"),
    }
}

fn parse_orphan_handling(mode: &str) -> Result<OrphanHandling> {
    Ok(match mode {
        "place" => OrphanHandling::Place,
        "warn" => OrphanHandling::Warn,
        "error" => OrphanHandling::Error,
        "discard" => OrphanHandling::Discard,
        other => bail!("unknown --orphan-handling mode: {other}"),
    })
}

/// The symbol names in a `--retain-symbols-file`, one per line.
/// Every non-object file the command line made the linker read. `--reproduce`
/// has to put them in the tar and `--dependency-file` has to name them, and
/// they are opened here rather than by the input layer that records the rest.
static AUX_FILES: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());

fn note_aux_file(path: impl Into<PathBuf>) {
    AUX_FILES
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .push(path.into());
}

/// Take what has accumulated. Draining keeps a second `parse` in the same
/// process (the tests do this) from inheriting the first one's files.
fn take_aux_files() -> Vec<PathBuf> {
    std::mem::take(&mut *AUX_FILES.lock().unwrap_or_else(|p| p.into_inner()))
}

fn read_symbol_list(path: &str) -> Result<Vec<Vec<u8>>> {
    note_aux_file(path);
    let text =
        std::fs::read(path).with_context(|| format!("reading --retain-symbols-file {path}"))?;
    Ok(text
        .split(|&b| b == b'\n')
        // A `#` comment is lld's convention for the ordering file, and a
        // symbol name never starts with one.
        .filter(|line| !line.trim_ascii_start().starts_with(b"#"))
        .map(|line| {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            line.iter()
                .position(|b| !b.is_ascii_whitespace())
                .map_or(&line[..0], |start| {
                    let end = line.iter().rposition(|b| !b.is_ascii_whitespace()).unwrap();
                    &line[start..=end]
                })
                .to_vec()
        })
        .filter(|name| !name.is_empty())
        .collect())
}

/// Reject a `--package-metadata` payload that is not JSON.
///
/// The note is read by a crash handler that expects to parse it; a shell
/// quoting mistake that turns the object into a fragment would otherwise be
/// discovered by whoever collects the crash, not by the build. ld checks
/// this too when it was built against libjansson.
fn check_package_metadata(text: &str) -> Result<()> {
    let bytes = text.as_bytes();
    let mut at = 0usize;
    if json_value(bytes, &mut at, 0).is_none() || {
        while at < bytes.len() && bytes[at].is_ascii_whitespace() {
            at += 1;
        }
        at != bytes.len()
    } {
        bail!("--package-metadata is not valid JSON: {text}");
    }
    Ok(())
}

/// One JSON value at `at`, advancing past it. `None` on anything malformed.
fn json_value(b: &[u8], at: &mut usize, depth: u32) -> Option<()> {
    // A deeply nested payload is a mistake either way, and the recursion is
    // the parser's own stack.
    if depth > 64 {
        return None;
    }
    while *at < b.len() && b[*at].is_ascii_whitespace() {
        *at += 1;
    }
    let byte = *b.get(*at)?;
    match byte {
        b'{' | b'[' => {
            let (close, is_object) = if byte == b'{' {
                (b'}', true)
            } else {
                (b']', false)
            };
            *at += 1;
            loop {
                while *at < b.len() && b[*at].is_ascii_whitespace() {
                    *at += 1;
                }
                if *b.get(*at)? == close {
                    *at += 1;
                    return Some(());
                }
                if is_object {
                    while *at < b.len() && b[*at].is_ascii_whitespace() {
                        *at += 1;
                    }
                    if *b.get(*at)? != b'"' {
                        return None;
                    }
                    json_value(b, at, depth + 1)?;
                    while *at < b.len() && b[*at].is_ascii_whitespace() {
                        *at += 1;
                    }
                    if *b.get(*at)? != b':' {
                        return None;
                    }
                    *at += 1;
                }
                json_value(b, at, depth + 1)?;
                while *at < b.len() && b[*at].is_ascii_whitespace() {
                    *at += 1;
                }
                match *b.get(*at)? {
                    b',' => *at += 1,
                    c if c == close => {
                        *at += 1;
                        return Some(());
                    }
                    _ => return None,
                }
            }
        }
        b'"' => {
            *at += 1;
            loop {
                match *b.get(*at)? {
                    b'"' => {
                        *at += 1;
                        return Some(());
                    }
                    b'\\' => *at += 2,
                    _ => *at += 1,
                }
            }
        }
        b't' | b'f' | b'n' => {
            for word in [&b"true"[..], b"false", b"null"] {
                if b[*at..].starts_with(word) {
                    *at += word.len();
                    return Some(());
                }
            }
            None
        }
        b'-' | b'0'..=b'9' => {
            let start = *at;
            *at += 1;
            while *at < b.len() && matches!(b[*at], b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-')
            {
                *at += 1;
            }
            (*at > start + usize::from(byte == b'-')).then_some(())
        }
        _ => None,
    }
}

fn parse_build_id(style: &str) -> Result<Option<BuildId>> {
    Ok(match style {
        "none" => None,
        "md5" | "uuid" => Some(BuildId::Hash(16)),
        s if s.starts_with("0x") || s.starts_with("0X") => {
            let hex = &s[2..];
            if hex.is_empty() || hex.len() % 2 != 0 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                bail!("--build-id={s}: expected an even-length hex string");
            }
            let bytes = (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect();
            Some(BuildId::Hex(bytes))
        }
        // sha1 / fast / tree / anything else: a 20-byte content hash.
        _ => Some(BuildId::Hash(20)),
    })
}

/// --unresolved-symbols=<mode>: which undefined references are errors.
///
/// Measured against GNU ld on a reference from a regular object: ignore-all
/// and ignore-in-object-files link, report-all and ignore-in-shared-libs
/// fail, and report-all fails even for a shared library, where undefined
/// symbols are otherwise allowed.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Unresolved {
    #[default]
    Default,
    IgnoreAll,
    ReportAll,
    IgnoreInObjectFiles,
    IgnoreInSharedLibs,
}

/// How a shared library binds references to its own exported symbols.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Bsymbolic {
    /// Default ELF semantics: exports are interposable (PLT/GOT-mediated).
    Off,
    /// -Bsymbolic-functions: function exports bind directly, data stays
    /// interposable.
    Functions,
    /// -Bsymbolic: everything binds directly within the library.
    All,
    /// --Bsymbolic-non-weak: everything except a WEAK definition, which
    /// stays interposable because being overridable is what weak means.
    NonWeak,
    /// --Bsymbolic-non-weak-functions: the same exemption, and data stays
    /// interposable as under -Bsymbolic-functions.
    NonWeakFunctions,
}

impl Bsymbolic {
    /// Whether a weak definition keeps its interposable binding.
    pub fn exempts_weak(self) -> bool {
        matches!(self, Bsymbolic::NonWeak | Bsymbolic::NonWeakFunctions)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum IcfArg {
    #[default]
    None,
    Safe,
    All,
}

/// Loader symbol-hash tables requested by `--hash-style`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum HashStyle {
    Sysv,
    Gnu,
    #[default]
    Both,
}

pub struct Args {
    pub inputs: Vec<Input>,
    pub lib_dirs: Vec<PathBuf>,
    /// `-F`: where to look for `.framework` bundles, before the SDK defaults.
    pub framework_dirs: Vec<PathBuf>,
    pub output: PathBuf,
    pub entry: String,
    /// Omit the output symbol table (-s; implies --strip-debug).
    pub strip_all: bool,
    /// Omit .debug_* sections but keep the symbol table (-S).
    pub strip_debug: bool,
    /// Print per-phase timing to stderr.
    pub stats: bool,
    /// Discard unreferenced sections.
    pub gc_sections: bool,
    /// --icf=all|safe|none: fold identical executable sections. "safe"
    /// honors SHT_LLVM_ADDRSIG address-significance; "all" folds every
    /// identical body (function-pointer identity may legally change).
    pub icf: IcfArg,
    /// Forbid shared objects; prefer .a in -l search.
    pub static_mode: bool,
    /// PT_INTERP contents for dynamic executables.
    pub dynamic_linker: String,
    /// Produce a position-independent executable (ET_DYN, base 0).
    pub pie: bool,
    /// Fork so the caller returns as soon as the output is written
    /// (teardown happens in the orphaned child). On by default.
    pub fork: bool,
    /// Worker threads for the parallel phases (`--threads=N`, `--no-threads`).
    /// `None` selects the default policy (see `bald::pool`).
    pub threads: Option<usize>,
    /// Executable stack: Some(true/false) forces it; None auto-detects from
    /// input .note.GNU-stack sections (default non-executable).
    pub execstack: Option<bool>,
    /// What an undefined reference does: fail (the default),
    /// `--warn-unresolved-symbols`, or `--noinhibit-exec`.
    pub undef_action: UndefAction,
    /// `-z nosectionheader`: write no section header table (and, since
    /// nothing could reach them without one, none of the tables it would
    /// have described).
    pub no_section_headers: bool,
    /// `--reverse-sections` / `--shuffle-sections[=SEED]`: disturb the order
    /// of input sections within their output section.
    pub section_order: SectionOrder,
    /// `--compress-sections=<glob>=<scheme>`: which non-allocated output
    /// sections to compress, and how. Later rules win over earlier ones.
    pub compress_rules: Vec<(String, DebugCompress)>,
    /// `--unique=PATTERN`: input sections matching the pattern each get an
    /// output section of their own instead of being merged by name.
    pub unique: Option<String>,
    /// `--symbol-ordering-file=FILE`: the sections defining these symbols go
    /// first in their output section, in this order — how a profile-driven
    /// build puts the hot code together.
    pub symbol_order: Vec<Vec<u8>>,
    /// `--warn-symbol-ordering`: say when a name in that file went unused.
    pub warn_symbol_ordering: bool,
    /// `--print-icf-sections`: report each section folded into another.
    pub print_icf_sections: bool,
    /// `--keep-unique=SYM`: the section defining SYM is not folded.
    pub keep_unique: Vec<String>,
    /// `--spare-program-headers=N`: leave N unused entries in the program
    /// header table for a post-link tool to fill in.
    pub spare_program_headers: u64,
    /// `--rosegment` (default) / `--no-rosegment`: whether read-only data
    /// gets a LOAD segment of its own or shares the executable one.
    pub rosegment: bool,
    /// `-N`/`-n`: one compact LOAD segment instead of page-separated ones.
    pub magic: Magic,
    /// `--verbose`: report the version and every file the link opens.
    pub verbose: bool,
    /// `--gc-keep-exported`: keep exported symbols alive under
    /// `--gc-sections` even when the output is an executable.
    pub gc_keep_exported: bool,
    /// `--ignore-unresolved-symbol=SYM`: this name being undefined is not an
    /// error and not a warning.
    pub ignore_unresolved: Vec<String>,
    /// Executable stack and RWX-segment diagnostics. Warning is the default,
    /// as in ld; the error forms fail the link.
    pub warn_execstack: bool,
    pub error_execstack: bool,
    pub warn_rwx_segments: bool,
    pub error_rwx_segments: bool,
    /// `-w`/`--no-warnings`.
    pub no_warnings: bool,
    /// `--audit`/`--depaudit`: audit libraries for this object (DT_AUDIT)
    /// and for its dependencies (DT_DEPAUDIT).
    pub audit: Vec<String>,
    pub depaudit: Vec<String>,
    /// `--filter`/`--auxiliary`: objects the loader consults for a symbol
    /// instead of (DT_FILTER) or before (DT_AUXILIARY) this one.
    pub filter: Vec<String>,
    pub auxiliary: Vec<String>,
    /// `--dependency-file=FILE`: write the make rule listing every input the
    /// link read, so a build system can re-run it when one changes.
    pub dependency_file: Option<PathBuf>,
    /// `--time-trace[=FILE]`: write a Chrome trace of the link's phases.
    /// `None` when off; the path defaults to `<output>.time-trace`.
    pub time_trace: Option<PathBuf>,
    /// `--time-trace-granularity=US`: drop trace events shorter than this.
    pub time_trace_granularity: u64,
    /// `--print-archive-stats=FILE`: how many members each archive holds and
    /// how many the link extracted.
    pub print_archive_stats: Option<PathBuf>,
    /// `--why-extract=FILE`: for each extracted archive member, the
    /// reference and the symbol that pulled it in.
    pub why_extract: Option<PathBuf>,
    /// `--print-symbol-counts=FILE`: gold's per-file symbol accounting.
    pub print_symbol_counts: Option<PathBuf>,
    /// `--gdb-index`: build the `.gdb_index` section gdb reads instead of
    /// scanning every compilation unit at startup.
    pub gdb_index: bool,
    /// `--separate-debug-file[=FILE]`: move the debug sections into a file
    /// of their own and leave a `.gnu_debuglink` behind. `None` when off;
    /// the path defaults to `<output>.dbg`.
    pub separate_debug_file: Option<PathBuf>,
    /// `--reproduce=FILE`: write a tar holding every input and a response
    /// file, so the link can be re-run somewhere else.
    pub reproduce: Option<PathBuf>,
    /// Files read at parse time that are inputs to the link without being
    /// objects: linker scripts, version scripts, `--dynamic-list`,
    /// `--symbol-ordering-file`, `--retain-symbols-file`. `--reproduce` and
    /// `--dependency-file` both have to name them.
    pub aux_files: Vec<PathBuf>,
    /// `--orphan-handling`: what a section the script never named does.
    pub orphan_handling: OrphanHandling,
    /// `--print-gc-sections`: report each section `--gc-sections` removed.
    pub print_gc_sections: bool,
    /// The `-z` requests that carry a value: loader flag bits and the stack
    /// size.
    pub z_flags: ZFlags,
    /// `--just-symbols=FILE` (also `-R FILE`): take the symbols of another
    /// program as absolute addresses, without linking any of its content.
    pub just_symbols: Vec<String>,
    /// `--allow-shlib-undefined`: do not check that the shared libraries on
    /// the line can bind their own references. ld's default is to check for
    /// an executable and to skip it for a shared library, and so is this.
    pub allow_shlib_undefined: bool,
    /// `--fatal-warnings`: a link that warned did not succeed.
    pub fatal_warnings: bool,
    /// `--retain-symbols-file=FILE`: the only names `.symtab` keeps. The
    /// file is read at parse time so a missing one fails the command line,
    /// not the link.
    pub retain_symbols: Option<Vec<Vec<u8>>>,
    /// `--package-metadata=JSON`: emit a `.note.package` note carrying the
    /// distribution's description of what built this binary. A crash handler
    /// reads it out of the core dump to name the package to report against.
    pub package_metadata: Option<String>,
    /// Emit a .note.gnu.build-id note. `None` disables it; the style selects
    /// the descriptor (a content hash of N bytes, or an explicit value).
    pub build_id: Option<BuildId>,
    /// Place RELRO sections in a PT_GNU_RELRO segment (read-only after
    /// relocation). On by default, like modern distro linkers.
    pub relro: bool,
    /// Build `.eh_frame_hdr` and the PT_GNU_EH_FRAME segment that points at
    /// it. On by default; `--no-eh-frame-hdr` drops both, which is what
    /// freestanding images that supply their own unwinder ask for.
    pub eh_frame_hdr: bool,
    /// Resolve all relocations at load time (BIND_NOW); makes .got.plt RELRO
    /// too (full RELRO).
    pub now: bool,
    /// Pack R_*_RELATIVE dynamic relocations into the compact RELR bitmap
    /// (.relr.dyn / DT_RELR). -z pack-relative-relocs / --pack-dyn-relocs=relr.
    pub pack_relative_relocs: bool,
    /// Dynamic symbol hash tables to emit (`--hash-style=sysv|gnu|both`).
    pub hash_style: HashStyle,
    /// Compress output `.debug_*` sections into the ELF `SHF_COMPRESSED`
    /// format. --compress-debug-sections=zlib|zstd.
    pub compress_debug: DebugCompress,
    /// Build a shared library (ET_DYN, no interpreter, exported dynsym,
    /// undefined symbols permitted).
    pub shared: bool,
    /// DT_SONAME for a shared library (-soname / -h).
    pub soname: Option<String>,
    /// ld64's `-arch`: what the compiler driver asked for. Only consulted to
    /// pick a slice out of a universal ("fat") input, which must happen before
    /// any object is parsed; the link's own target arch still comes from the
    /// objects themselves.
    pub arch: Option<String>,
    /// ld64's `-dead_strip`: drop code nothing reaches.
    pub dead_strip: bool,
    /// ld64's `-bundle`: emit MH_BUNDLE rather than MH_DYLIB.
    pub bundle: bool,
    /// ld64's `-ObjC`: load archive members carrying Objective-C metadata
    /// whether or not anything references them.
    pub objc_load: bool,
    /// `-x` / `--discard-all`: omit local symbols from the output table.
    pub discard_locals: bool,
    /// `-undefined dynamic_lookup` (or `-flat_namespace`): a symbol nothing
    /// defines is bound by dyld at runtime instead of failing the link.
    pub undefined_dynamic: bool,
    /// `-flat_namespace`: resolve by name across all images rather than by
    /// (image, name).
    pub flat_namespace: bool,
    /// `-compatibility_version` / `-current_version`, as the packed
    /// `xxxx.yy.zz` LC_ID_DYLIB encoding. `None` keeps ld64's 1.0.0 default.
    pub compatibility_version: Option<u32>,
    pub current_version: Option<u32>,
    /// `-dependency_info <path>`: where to write the file Xcode reads back to
    /// decide what needs rebuilding.
    pub dependency_info: Option<PathBuf>,
    /// `-sectcreate <seg> <sect> <file>`: extra sections taken from files.
    pub sectcreate: Vec<(String, String, PathBuf)>,
    /// `-lto_library <path>`: the libLTO to compile bitcode inputs with.
    pub lto_library: Option<PathBuf>,
    /// `-alias <symbol> <alias>`: extra external names for existing symbols.
    pub aliases: Vec<(String, String)>,
    /// `-segprot <seg> <max> <init>`: protection overrides, as VM_PROT bits.
    pub segprot: Vec<(String, i32, i32)>,
    /// `-sectalign <seg> <sect> <n>`: minimum alignment, as a power of two.
    pub sectalign: Vec<(String, String, u32)>,
    /// `-order_file`: symbol names, in the order their code should be laid out.
    pub order_file: Option<Vec<String>>,
    /// `-unexported_symbols_list`: names that must not be external.
    pub unexported_symbols: Option<Vec<String>>,
    /// `-headerpad <hex>`: bytes to reserve after the load commands.
    pub headerpad: Option<u64>,
    /// `-headerpad_max_install_names`: reserve enough for every install name
    /// in the image to be rewritten to a maximum-length path.
    pub headerpad_max: bool,
    /// ld64's `-syslibroot`: the SDK root that default library search paths
    /// are taken relative to. The compiler driver passes this instead of an
    /// explicit `-L` for the SDK, so a link driven by `cc` finds nothing
    /// without it.
    pub syslibroot: Option<PathBuf>,
    /// GNU `--sysroot`: expands `-L=...`, `-L$SYSROOT/...`, and linker-script
    /// SEARCH_DIR entries using those spellings.
    pub sysroot: Option<PathBuf>,
    /// `-platform_version <platform> <min> <sdk>`, packed exactly as
    /// LC_BUILD_VERSION stores it: (platform id, minimum OS, SDK).
    pub platform_version: (u32, u32, u32),
    /// ld64's `-no_fixup_chains`: fall back to the classic LC_DYLD_INFO
    /// opcode streams. Chained fixups are the DEFAULT, as in ld64; this is the
    /// escape hatch, and the only thing that still exercises the opcode
    /// encoders.
    pub no_fixup_chains: bool,
    /// ld64's `-ignore_optimization_hints`: leave ARM64 LOH instruction
    /// sequences unrelaxed.
    pub ignore_optimization_hints: bool,
    /// `-exported_symbols_list` contents: the only names to export.
    pub exported_symbols: Option<Vec<String>>,
    /// Colon-joined DT_RUNPATH loader search paths (-rpath / -R).
    pub rpath: Vec<String>,
    /// Export every defined global symbol into the dynamic symbol table of an
    /// executable (-E / --export-dynamic), so a dlopen'd module or a DSO can
    /// bind back to the main program. Always true for a shared library.
    pub export_dynamic: bool,
    /// Parsed --version-script: controls which defined globals are exported and
    /// assigns them symbol versions.
    pub version_script: Option<bald_version_script::VersionScript>,
    /// Symbols named by --dynamic-list / --export-dynamic-symbol and their
    /// variants: an executable adds them to .dynsym, and a shared library
    /// keeps them interposable even under symbolic binding.
    pub dynamic_list: Option<bald_version_script::DynamicList>,
    /// Data symbols count as listed: --dynamic-list-data asks for it, and
    /// -Bsymbolic-functions *is* symbolic binding with that same rule — but
    /// only while no explicit list option is present, which replaces it.
    pub dynamic_data: bool,
    /// A --dynamic-list* option was given, as opposed to only an
    /// --export-dynamic-symbol* one. In a shared library that means symbolic
    /// binding with the list as its exception set: every unlisted export
    /// binds directly, exactly as -Bsymbolic would.
    pub dynamic_list_symbolic: bool,
    /// --no-undefined-version: exact names in the version script that match
    /// no defined symbol are errors (GNU semantics; rustc passes this).
    pub no_undefined_version: bool,
    /// Content hash of aux inputs read at parse time (version scripts):
    /// folded into the null-link args hash so content edits re-link.
    pub aux_hash: u64,
    /// --wrap symbols: an undefined reference to `sym` resolves to
    /// `__wrap_sym`, and `__real_sym` resolves to `sym`.
    pub wrap: Vec<String>,
    /// --allow-multiple-definition: keep the first definition of a duplicated
    /// strong symbol instead of erroring.
    pub allow_multiple_def: bool,
    /// --defsym name=value: inject an absolute defined symbol.
    pub defsyms: Vec<(String, u64)>,
    /// --defsym name=other: define `name` as an alias of symbol `other`.
    pub defsym_aliases: Vec<(String, String)>,
    /// -Bsymbolic / -Bsymbolic-functions intra-library binding.
    pub bsymbolic: Bsymbolic,
    /// -u/--undefined/--require-defined: enter these as strong undefined
    /// references (forcing archive extraction; an unsatisfied one is an error).
    pub undefined: Vec<String>,
    /// --exclude-libs: archives whose symbols are not exported from a shared
    /// library's dynsym ("ALL" covers every archive).
    pub exclude_libs: Vec<String>,
    /// -z defs / --no-undefined: forbid undefined symbols in -shared links.
    pub no_undefined: bool,
    /// --section-start=NAME=ADDR, and the -Ttext/-Tdata/-Tbss spellings: an
    /// explicit virtual address for one output section. GNU ld gives such a
    /// section a LOAD segment of its own so the file offset stays compact
    /// while the address jumps, and Bald does the same.
    pub section_start: Vec<(String, u64)>,
    /// --spare-dynamic-tags=N: extra DT_NULL slots at the end of .dynamic,
    /// which post-link tools use to add tags without moving the section.
    pub spare_dynamic_tags: u64,
    /// --unresolved-symbols=<mode>.
    pub unresolved: Unresolved,
    /// -init/-fini: symbol whose address DT_INIT/DT_FINI carries.
    pub init: Option<String>,
    pub fini: Option<String>,
    /// --incremental: lay out .text-class sections with growth slack so
    /// future size-drifting edits can be patched in place. Deterministic;
    /// costs output size.
    pub incremental: bool,
    /// -Map <file>: write a link map.
    pub map_file: Option<PathBuf>,
    /// -M/--print-map: write the link map to stdout.
    pub print_map: bool,
    /// `-t`: name each input file as it is read.
    pub trace: bool,
    /// `-why_load`: name the symbol that caused each archive member to load.
    pub why_load: bool,
    /// -z max-page-size=N: loadable-segment alignment.
    pub max_page_size: Option<u64>,
    /// -Ttext-segment=<addr>: load address of the first segment (non-PIE).
    pub image_base: Option<u64>,
    /// `-T`/`--script`: the SECTIONS command of a linker script — which
    /// output section each input section joins, in what order, at what
    /// address (see `bald_script`), or, with INSERT, a block added to the
    /// linker's own layout. The rest of the script is applied while parsing
    /// the arguments: INPUT/GROUP entries join the input list, ENTRY()
    /// supplies the entry symbol when `-e` did not, SEARCH_DIR() the
    /// library path.
    pub script_sections: Option<std::sync::Arc<bald_script::Sections>>,
    /// `OUTPUT_FORMAT(...)` from a `-T` script: the target it was written
    /// for. Checked against the architecture the objects turn out to be,
    /// so a script for another machine is refused rather than half-applied.
    pub script_format: Option<String>,
    /// `FORCE_COMMON_ALLOCATION`: allocate common symbols even under `-r`.
    pub force_common: bool,
    /// `--why-live=<glob>`: for each matching symbol that survived
    /// `--gc-sections`, the chain of references that kept it.
    pub why_live: Vec<String>,
    /// `--dependent-libraries` (the default): add the libraries an object
    /// asks for in its `.deplibs` section, the way lld does.
    pub dependent_libraries: bool,
    /// `--no-gnu-unique`: write STB_GNU_UNIQUE symbols as ordinary globals,
    /// for a loader (or a `dlclose`-heavy program) that does not want the
    /// once-only semantics.
    pub gnu_unique: bool,
    /// `--use-android-relr-tags`: spell the RELR tags the way Android's
    /// loader learned them, before the generic ABI adopted the feature.
    pub android_relr_tags: bool,
    /// `--android-memtag-mode=<none|sync|async>` and the heap/stack
    /// switches: the `.note.android.memtag` note that tells Android's loader
    /// to run this program with memory tagging.
    pub memtag_mode: Option<MemtagMode>,
    pub memtag_heap: bool,
    pub memtag_stack: bool,
    /// `--execute-only`: the text segment is executable and not readable.
    pub execute_only: bool,
    /// `--undefined-glob=<pattern>`: `-u` over a glob, extracting every
    /// archive member that defines a matching symbol.
    pub undefined_glob: Vec<String>,
    /// `--error-limit=N`: how many of a list of errors to print (0: all).
    pub error_limit: usize,
    /// `--save-temps`: keep the LTO plugin's intermediate objects.
    pub save_temps: bool,
    /// `--call-graph-profile-sort`: order text sections by the call graph
    /// the objects carry in `.llvm.call-graph-profile`. On by default, as in
    /// lld — a link whose inputs have no such section pays nothing.
    pub call_graph_profile_sort: bool,
    /// `--call-graph-ordering-file=FILE`: the same graph, given as
    /// `<caller> <callee> <count>` lines instead of measured sections.
    pub call_graph_order: Vec<(String, String, u64)>,
    /// `--print-symbol-order=FILE`: write the order the call graph produced,
    /// in the form `--symbol-ordering-file` reads back.
    pub print_symbol_order: Option<PathBuf>,
    /// `--remap-inputs=<glob>=<file>` and `--remap-inputs-file=<file>`:
    /// rewrite an input path just before it is opened, so a link can be
    /// re-run against files that have moved.
    pub remap_inputs: Vec<(String, String)>,
    /// Bare `--unique`: every ORPHAN input section — one no linker script
    /// names — gets an output section of its own.
    pub unique_orphans: bool,
    /// riscv64 linker relaxation (`--no-relax` turns it off), and its
    /// gp-relative half on its own (`--no-relax-gp`). Both on by default, as
    /// in GNU ld. ld splits the gp form out because an access rewritten to
    /// read from `gp` is only correct if the program really does load that
    /// register. Neither means anything on a target that does not relax.
    pub relax: bool,
    pub relax_gp: bool,
    /// `--no-define-common` / `INHIBIT_COMMON_ALLOCATION`: do not give common
    /// symbols addresses. Only meaningful for a shared library, where they
    /// become imports the loader binds to whoever does define them — which is
    /// why ld rejects the option for anything else, and so does this.
    pub no_define_common: bool,
    /// `NOCROSSREFS` groups from a script: (to_only, output section names).
    pub no_cross_refs: Vec<(bool, Vec<Vec<u8>>)>,
    /// `--oformat binary`: write the loadable image itself — no ELF headers,
    /// sections laid out by load address — which is what a flash programmer
    /// takes and what `objcopy -O binary` produces from an ELF.
    pub oformat_binary: bool,
    /// `--print-memory-usage`: report how much of each MEMORY region the
    /// link spent.
    pub print_memory_usage: bool,
    /// `-y`/`--trace-symbol`: report every file that defines or references
    /// these names.
    pub trace_symbols: Vec<String>,
    /// `--cref`: print the cross-reference table.
    pub cref: bool,
    /// `--emit-relocs`/`-q`: keep the relocations in the output, rewritten
    /// against the output's sections and symbols. What the Linux kernel's
    /// build reads to relocate itself, and what any tool that wants to know
    /// where the linker patched needs.
    pub emit_relocs: bool,
    /// `--check-sections`: refuse an image whose allocated sections overlap.
    /// On by default, as in GNU ld — a script places sections by hand, and
    /// two of them landing on the same bytes is a mistake worth a name.
    pub check_sections: bool,
    /// --subsystem <name>: Windows PE subsystem (console/windows/...).
    pub subsystem: Option<String>,
    /// PE32+ optional-header controls. They are harmless for other formats
    /// and retain the Windows defaults until the corresponding GNU option is
    /// present.
    pub pe_stack_reserve: u64,
    pub pe_stack_commit: u64,
    pub pe_heap_reserve: u64,
    pub pe_heap_commit: u64,
    pub pe_os_version: (u16, u16),
    pub pe_image_version: (u16, u16),
    pub pe_subsystem_version: (u16, u16),
    pub pe_file_alignment: u32,
    pub pe_section_alignment: u32,
    /// `--pdb FILE`: emit a PE CodeView record and the matching PDB file.
    pub pdb: Option<PathBuf>,
    /// MinGW DLL side outputs and automatic export selection.
    pub out_implib: Option<PathBuf>,
    pub output_def: Option<PathBuf>,
    pub export_all_symbols: bool,
    /// Explicit PE exports from `/EXPORT:<spec>` or `--export <spec>`.
    /// Kept verbatim for the PE writer, which shares their grammar with
    /// object-embedded `.drectve` `/EXPORT:` records.
    pub pe_exports: Vec<String>,
    /// Module-definition inputs named explicitly with `/DEF:<path>`.
    /// They remain in `inputs` as well so input ordering, reproduction, and
    /// the ordinary no-input check continue to see the file.
    pub pe_definitions: Vec<PathBuf>,
    pub pe_large_address_aware: bool,
    /// `-nostdlib`: for PE, suppress libraries requested by COFF
    /// `/DEFAULTLIB:` directives. Compiler drivers already apply this option
    /// before invoking an ELF linker, so other backends need no extra action.
    pub no_default_libraries: bool,
    /// -r/--relocatable: merge inputs into one relocatable object instead of
    /// producing an executable image.
    pub relocatable: bool,
    /// -plugin <path>: the LTO plugin shared object (GCC's liblto_plugin.so
    /// or LLVM's LLVMgold.so). collect2 passes this on every link.
    pub plugin: Option<String>,
    /// -plugin-opt=<opt> arguments forwarded to the plugin verbatim.
    pub plugin_opts: Vec<String>,
}

/// `--android-memtag-mode`: how the kernel should report a tag mismatch.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MemtagMode {
    None,
    Sync,
    Async,
}

impl MemtagMode {
    /// The value the note carries, from Android's `NT_ANDROID_TYPE_MEMTAG`.
    pub fn bits(self) -> u32 {
        match self {
            MemtagMode::None => 0,
            MemtagMode::Async => 1,
            MemtagMode::Sync => 2,
        }
    }
}

/// GNU and lld both accept a long option with one dash or two; bald's arms
/// each spell it one way, according to which linker's tradition the option
/// comes from. This maps the other spelling onto the arm's, value and all,
/// so a command line written for either linker works here.
///
/// The two tables are what they are because the arms are: an option whose
/// arm is single-dash needs the double-dash spelling folded down, and one
/// whose arm is double-dash needs the reverse. Getting a name into the wrong
/// list turns a working option into "unknown flag", so the test that walks
/// lld's whole `--help` guards this.
fn canonical_option(arg: &'static str) -> Option<&'static str> {
    /// Arms spelled with ONE dash: fold `--x` down to `-x`.
    const TO_SINGLE: &[&str] = &[
        "Bstatic",
        "Bdynamic",
        "Bshareable",
        "Bsymbolic",
        "Bsymbolic-functions",
        "Bno-symbolic",
        "Bgroup",
        "dn",
        "dy",
        "call_shared",
        "non_shared",
        "pie",
        "no-pie",
        "nostdlib",
        "plugin",
        "shared",
        "static",
        "soname",
        "init",
        "fini",
        "rpath",
        "rpath-link",
        "export-dynamic",
        "EL",
        "EB",
        "Ttext",
        "Tdata",
        "Tbss",
    ];
    /// Arms spelled with TWO dashes: raise `-x` to `--x`, which is how GNU
    /// spells most of these on a real command line.
    const TO_DOUBLE: &[&str] = &[
        "defsym",
        "whole-archive",
        "no-whole-archive",
        "start-group",
        "end-group",
        "as-needed",
        "no-as-needed",
        "version-script",
        "dynamic-list",
        "gc-sections",
        "no-gc-sections",
        "print-map",
        "strip-all",
        "strip-debug",
        "trace",
        "verbose",
        "warn-common",
        "wrap",
        "exclude-libs",
        // NOT "undefined": ld64 spells `-undefined dynamic_lookup` with one
        // dash and means something else entirely by it.
        "icf",
        "build-id",
    ];
    /// Values attached with `=` whose single-dash arm accepts them that way.
    const ATTACHED_SINGLE: &[&str] = &[
        "Ttext",
        "Tdata",
        "Tbss",
        "Ttext-segment",
        "hash-style",
        "plugin-opt",
    ];
    if let Some(rest) = arg.strip_prefix("--") {
        let (name, attached) = match rest.split_once('=') {
            Some((name, _)) => (name, true),
            None => (rest, false),
        };
        let fold = if attached {
            ATTACHED_SINGLE.contains(&name)
        } else {
            TO_SINGLE.contains(&name)
        };
        return fold.then(|| &*String::leak(format!("-{rest}")));
    }
    let rest = arg.strip_prefix('-')?;
    let name = rest.split('=').next().unwrap_or(rest);
    TO_DOUBLE
        .contains(&name)
        .then(|| &*String::leak(format!("--{rest}")))
}

pub fn parse<I: Iterator<Item = &'static str>>(mut argv: I) -> Result<Args> {
    // A parse that failed leaves its files behind; the next one in the same
    // process (the tests parse many times) must not inherit them.
    let _ = take_aux_files();
    let mut inputs = Vec::new();
    let mut lib_dirs = Vec::new();
    let mut framework_dirs: Vec<PathBuf> = Vec::new();
    let mut output = PathBuf::from("a.out");
    let mut entry = String::from("_start");
    let mut strip_all = false;
    let mut strip_debug = false;
    let mut stats = false;
    let mut fork = true;
    let mut threads: Option<usize> = None;
    let mut gc_sections = false;
    let mut icf = IcfArg::None;
    let mut static_mode = false;
    let mut dynamic_linker = String::from("/lib64/ld-linux-x86-64.so.2");
    let mut pie = false;
    let mut as_needed = false;
    let mut whole_archive = false;
    let mut link_static = false;
    let mut build_id: Option<BuildId> = None;
    let mut package_metadata: Option<String> = None;
    let mut retain_symbols: Option<Vec<Vec<u8>>> = None;
    let mut undef_action = UndefAction::default();
    let mut fatal_warnings = false;
    let mut allow_shlib_undefined = false;
    let mut just_symbols: Vec<String> = Vec::new();
    let mut z = ZOptions::default();
    let mut print_gc_sections = false;
    let mut orphan_handling = OrphanHandling::default();
    let mut dependency_file: Option<PathBuf> = None;
    let mut binary_format = false;
    let mut magic = Magic::default();
    let mut lazy_objects = false;
    let mut unique: Option<String> = None;
    let mut section_order = SectionOrder::Input;
    let mut compress_rules: Vec<(String, DebugCompress)> = Vec::new();
    let mut symbol_order: Vec<Vec<u8>> = Vec::new();
    let mut warn_symbol_ordering = false;
    let mut print_icf_sections = false;
    let mut keep_unique: Vec<String> = Vec::new();
    let mut spare_program_headers = 0u64;
    let mut rosegment = true;
    let mut verbose = false;
    let mut gc_keep_exported = false;
    let mut ignore_unresolved: Vec<String> = Vec::new();
    let mut warn_execstack = true;
    let mut error_execstack = false;
    let mut warn_rwx_segments = true;
    let mut error_rwx_segments = false;
    let mut no_warnings = false;
    let mut audit: Vec<String> = Vec::new();
    let mut depaudit: Vec<String> = Vec::new();
    let mut filter: Vec<String> = Vec::new();
    let mut auxiliary: Vec<String> = Vec::new();
    let mut eh_frame_hdr = true;
    let mut hash_style = HashStyle::Both;
    let mut compress_debug = DebugCompress::None;
    let mut shared = false;
    let mut soname: Option<String> = None;
    let mut arch: Option<String> = None;
    let mut dead_strip = false;
    let mut bundle = false;
    let mut objc_load = false;
    let mut discard_locals = false;
    let mut undefined_dynamic = false;
    let mut flat_namespace = false;
    let mut compatibility_version: Option<u32> = None;
    let mut current_version: Option<u32> = None;
    let mut dependency_info: Option<PathBuf> = None;
    let mut sectcreate: Vec<(String, String, PathBuf)> = Vec::new();
    let mut sectalign: Vec<(String, String, u32)> = Vec::new();
    let mut segprot: Vec<(String, i32, i32)> = Vec::new();
    let mut aliases: Vec<(String, String)> = Vec::new();
    let mut lto_library: Option<PathBuf> = None;
    let mut unexported_symbols: Option<Vec<String>> = None;
    let mut order_file: Option<Vec<String>> = None;
    let mut headerpad: Option<u64> = None;
    let mut headerpad_max = false;
    let mut export_dynamic = false;
    let mut rpath: Vec<String> = Vec::new();
    let mut no_fixup_chains = false;
    let mut ignore_optimization_hints = false;
    let mut exported_symbols: Option<Vec<String>> = None;
    let mut syslibroot: Option<PathBuf> = None;
    let mut sysroot: Option<PathBuf> = None;
    let mut platform_version = (1, 11 << 16, 11 << 16); // macOS 11 fallback
    let mut version_script: Option<bald_version_script::VersionScript> = None;
    let mut version_text: Vec<String> = Vec::new();
    let mut dynamic_list: Option<bald_version_script::DynamicList> = None;
    let mut dynamic_list_symbolic = false;
    let mut dynamic_data = false;
    // Any option that names symbols explicitly. Its mere presence — matching
    // nothing is enough — is what displaces -Bsymbolic-functions' implicit
    // "data is listed" rule, exactly as GNU ld's `dynamic_list == NULL` test
    // does.
    let mut dynamic_list_explicit = false;
    let mut no_undefined_version = false;
    let mut aux_hash: u64 = 0;

    let mut time_trace: Option<PathBuf> = None;
    let mut time_trace_on = false;
    let mut time_trace_granularity: u64 = 500;
    let mut print_archive_stats: Option<PathBuf> = None;
    let mut why_extract: Option<PathBuf> = None;
    let mut print_symbol_counts: Option<PathBuf> = None;
    let mut reproduce: Option<PathBuf> = None;
    let mut gdb_index = false;
    let mut separate_debug_file: Option<PathBuf> = None;
    let mut separate_debug_on = false;
    let mut wrap: Vec<String> = Vec::new();
    let mut defsyms: Vec<(String, u64)> = Vec::new();
    let mut defsym_aliases: Vec<(String, String)> = Vec::new();
    let mut bsymbolic = Bsymbolic::Off;
    let mut undefined: Vec<String> = Vec::new();
    let mut exclude_libs: Vec<String> = Vec::new();
    // GNU ld reserves five by default, and tools like patchelf rely on
    // finding room there.
    let mut spare_dynamic_tags: u64 = 5;
    let mut section_start: Vec<(String, u64)> = Vec::new();
    let mut unresolved = Unresolved::Default;
    let mut init: Option<String> = None;
    let mut fini: Option<String> = None;
    let mut incremental = false;
    let mut map_file: Option<PathBuf> = None;
    let mut print_map = false;
    let mut trace = false;
    let mut why_load = false;
    let mut image_base: Option<u64> = None;
    let mut script_sections: Option<std::sync::Arc<bald_script::Sections>> = None;
    let mut script_format: Option<String> = None;
    let mut startup_file: Option<String> = None;
    let mut force_common = false;
    let mut inhibit_common = false;
    let mut default_symver = false;
    let mut unique_orphans = false;
    let mut relax = true;
    let mut relax_gp = true;
    let mut remap_inputs: Vec<(String, String)> = Vec::new();
    let mut why_live: Vec<String> = Vec::new();
    let mut dependent_libraries = true;
    let mut gnu_unique = true;
    let mut android_relr_tags = false;
    let mut memtag_mode: Option<MemtagMode> = None;
    let mut memtag_heap = false;
    let mut memtag_stack = false;
    let mut execute_only = false;
    let mut undefined_glob: Vec<String> = Vec::new();
    let mut error_limit: usize = 20;
    let mut save_temps = false;
    let mut call_graph_profile_sort = true;
    let mut call_graph_order: Vec<(String, String, u64)> = Vec::new();
    let mut print_symbol_order: Option<PathBuf> = None;
    let mut no_cross_refs: Vec<(bool, Vec<Vec<u8>>)> = Vec::new();
    let mut oformat_binary = false;
    let mut print_memory_usage = false;
    let mut check_sections = true;
    let mut trace_symbols: Vec<String> = Vec::new();
    let mut cref = false;
    let mut emit_relocs = false;
    let mut output_from_script: Option<String> = None;
    let mut script_entry: Option<String> = None;
    let mut entry_explicit = false;
    let mut subsystem: Option<String> = None;
    let mut pe_stack_reserve = 0x10_0000;
    let mut pe_stack_commit = 0x1000;
    let mut pe_heap_reserve = 0x10_0000;
    let mut pe_heap_commit = 0x1000;
    let mut pe_os_version = (6, 0);
    let mut pe_image_version = (0, 0);
    let mut pe_subsystem_version = (6, 0);
    let mut pe_file_alignment = 0x200;
    let mut pe_section_alignment = 0x1000;
    let mut pdb: Option<PathBuf> = None;
    let mut out_implib: Option<PathBuf> = None;
    let mut output_def: Option<PathBuf> = None;
    let mut export_all_symbols = false;
    let mut pe_exports: Vec<String> = Vec::new();
    let mut pe_definitions: Vec<PathBuf> = Vec::new();
    let mut pe_large_address_aware = true;
    let mut no_default_libraries = false;
    let mut relocatable = false;
    let mut plugin: Option<String> = None;
    let mut plugin_opts: Vec<String> = Vec::new();

    while let Some(arg) = argv.next() {
        // Keep slash-form recognition narrow so ordinary absolute Unix paths
        // such as `/tmp/input.obj` remain input filenames.
        let bytes = arg.as_bytes();
        if bytes.len() >= b"/export:".len()
            && bytes[..b"/export:".len()].eq_ignore_ascii_case(b"/export:")
        {
            let value = &arg[b"/export:".len()..];
            if value.is_empty() {
                bail!("/EXPORT: requires an export specification");
            }
            pe_exports.push(value.to_string());
            continue;
        }
        if bytes.len() >= b"/def:".len()
            && bytes[..b"/def:".len()].eq_ignore_ascii_case(b"/def:")
        {
            let value = &arg[b"/def:".len()..];
            if value.is_empty() {
                bail!("/DEF: requires a module-definition path");
            }
            pe_definitions.push(PathBuf::from(value));
            inputs.push(Input {
                kind: InputKind::File(value),
                direct: false,
                as_needed,
                weak: false,
                whole_archive,
                link_static,
                binary: binary_format,
                lazy: lazy_objects,
            });
            continue;
        }
        // Fast path: anything not starting with '-' is an input file. The
        // option match below is a long chain of literal and prefix tests all
        // beginning with '-'; on a many-object command line, running a few
        // dozen of them per object file was ~4% of the whole link's
        // instructions.
        if !arg.starts_with('-') {
            inputs.push(Input {
                kind: InputKind::File(arg),
                direct: true,
                as_needed,
                weak: false,
                whole_archive,
                link_static,
                binary: binary_format,
                lazy: lazy_objects,
            });
            continue;
        }
        // One dash or two: the same option either way.
        let arg: &'static str = canonical_option(arg).unwrap_or(arg);
        let mut next = |flag: &str| -> Result<&'static str> {
            argv.next()
                .ok_or_else(|| anyhow::anyhow!("{flag} requires an argument"))
        };
        match arg {
            "-o" | "--output" => output = PathBuf::from(next("-o")?),
            "-e" | "--entry" => {
                entry = next("-e")?.to_string();
                entry_explicit = true;
            }
            "-L" | "--library-path" => lib_dirs.push(PathBuf::from(next("-L")?)),
            "-F" => framework_dirs.push(PathBuf::from(next("-F")?)),
            // -weak_framework differs only in how dyld treats a missing
            // symbol at runtime; the search is the same, and bald does not
            // yet distinguish weak imports here.
            "-framework" | "-weak_framework" => inputs.push(Input {
                kind: InputKind::Framework(next(arg)?.to_string()),
                direct: false,
                as_needed,
                weak: arg == "-weak_framework",
                whole_archive,
                link_static,
                binary: binary_format,
                lazy: lazy_objects,
            }),
            // -b/--format: how the inputs that follow are read. `binary`
            // embeds the file; every other name is the ELF this linker
            // reads anyway, and a name for another target is refused rather
            // than silently ignored.
            "-b" | "--format" => binary_format = check_input_format(next(arg)?)?,
            // This exact ld64 option must precede the joined `-bFORMAT`
            // spelling below, or `-bundle` is misread as `-b undle`.
            "-bundle" => {
                shared = true;
                bundle = true;
            }
            s if s.starts_with("--format=") => {
                binary_format = check_input_format(&s["--format=".len()..])?
            }
            s if s.starts_with("-b") && s.len() > 2 => {
                binary_format = check_input_format(&s[2..])?
            }
            "-l" | "--library" => inputs.push(Input {
                kind: InputKind::Lib(next("-l")?.to_string()),
                direct: false,
                as_needed,
                weak: false,
                whole_archive,
                link_static,
                binary: binary_format,
                lazy: lazy_objects,
            }),
            "--stats" => stats = true,
            "-s" | "--strip-all" => strip_all = true,
            "-S" | "--strip-debug" => strip_debug = true,
            "--no-fork" => fork = false,
            // Thread control, spelled as mold and lld spell it. Build systems
            // do pass these through; an unknown-flag bail on `--threads=N`
            // fails the link outright.
            "--no-threads" => threads = Some(1),
            "--threads" => threads = None,
            s if s.starts_with("--threads=") => {
                let v = &s["--threads=".len()..];
                match v.parse::<usize>() {
                    Ok(n) if n > 0 => threads = Some(n),
                    _ => bail!("--threads: expected a positive count, got {v}"),
                }
            }
            "-v" | "--version" | "-V" => {
                println!("bald {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            "--help" => {
                print_help();
                std::process::exit(0);
            }
            "-static" | "--static" => static_mode = true,
            // Positional library-search toggles (GNU ld / Solaris ld spellings).
            // Unlike -static these don't force the whole link static — they only
            // steer subsequent -l between lib<name>.a and lib<name>.so.
            "-Bstatic" | "-dn" | "-non_shared" => link_static = true,
            "-Bdynamic" | "-dy" | "-call_shared" => link_static = false,
            // --start-group/--end-group are no-ops: archive extraction is a
            // reachability fixpoint, so circular archive dependencies resolve
            // without grouping. The other flags are accepted so compiler
            // drivers can invoke us.
            "-pie" | "--pic-executable" => pie = true,
            "-no-pie" | "--no-pie" => pie = false,
            "-shared" | "--shared" | "-Bshareable" | "--dll" => shared = true,
            // Mach-O spellings: -dylib builds a shared library; -install_name
            // is its recorded id (the DT_SONAME analogue).
            // Mach-O whole-archive spellings. GNU ld's --whole-archive is a
            // positional toggle; ld64's -all_load is global and -force_load
            // names ONE archive, so the flag has to attach to that input
            // rather than to a region of the command line.
            "-all_load" => whole_archive = true,
            // A library whose absence at runtime is tolerated.
            "-weak_library" => inputs.push(Input {
                kind: InputKind::File(next("-weak_library")?),
                direct: false,
                as_needed,
                weak: true,
                whole_archive,
                link_static,
                binary: binary_format,
                lazy: lazy_objects,
            }),
            s2 if s2.starts_with("-weak-l") => inputs.push(Input {
                kind: InputKind::Lib(s2["-weak-l".len()..].to_string()),
                direct: false,
                as_needed,
                weak: true,
                whole_archive,
                link_static,
                binary: binary_format,
                lazy: lazy_objects,
            }),
            // ld64's -ObjC: pull every archive member that defines an
            // Objective-C class or category, even if nothing references it.
            // A category adds methods to a class that already exists, so
            // nothing ever refers to the member by symbol and normal archive
            // extraction leaves it out — the program then fails at runtime
            // with an unrecognised selector.
            "-ObjC" => objc_load = true,
            "-force_load" => {
                let p = next("-force_load")?;
                inputs.push(Input {
                    kind: InputKind::File(p),
                    direct: false,
                    as_needed,
                weak: false,
                    whole_archive: true,
                    link_static,
                    binary: binary_format,
                lazy: lazy_objects,
                });
            }
            // Mach-O flags beginning with `-m` MUST be claimed here, ahead of
            // the `-m<emulation>` prefix rule below, which would otherwise
            // read `-map` as `-m ap` and fail with "unsupported emulation ap"
            // — a baffling error for someone who just asked for a map.
            // `-multiply_defined suppress` reported "unsupported emulation
            // ultiply_defined" for the same reason.
            //
            //   -multiply_defined          bald already takes the first
            //                              definition and does not warn
            //   -max_default_common_align  an alignment CAP; ignoring it can
            //                              only over-align, never under-align
            "-multiply_defined" | "-max_default_common_align" => {
                next(arg)?;
            }
            // ld64 spells the link map `-map <file>`; GNU spells it `-Map`.
            "-map" => map_file = Some(PathBuf::from(next(arg)?)),
            "-dylib" | "--dylib" => shared = true,
            "-install_name" | "--install_name" | "-dylib_install_name" => {
                soname = Some(next(arg)?.to_string())
            }
            "-arch" => {
                // The target arch is still INFERRED from the input objects —
                // this only records what the driver asked for, because
                // selecting a slice of a universal input has to happen before
                // any object is parsed, and there is nothing else to go on
                // when every input is universal.
                arch = Some(next(arg)?.to_string());
            }
            "-platform_version" => {
                // clang's Mach-O driver passes: -platform_version <plat> <min> <sdk>
                let platform = parse_macho_platform(next(arg)?)?;
                let minos = parse_dylib_version(next(arg)?)?;
                let sdk = parse_dylib_version(next(arg)?)?;
                platform_version = (platform, minos, sdk);
            }
            "-soname" | "-h" | "--soname" => soname = Some(next(arg)?.to_string()),
            "-E" | "--export-dynamic" | "-export-dynamic" => export_dynamic = true,
            "--no-export-dynamic" => export_dynamic = false,
            "-syslibroot" => syslibroot = Some(PathBuf::from(next("-syslibroot")?)),
            // Driver noise from `cc`. None of these changes what the output
            // MEANS, so accepting and ignoring them is what lets a
            // toolchain-driven link work at all:
            //   -demangle/-no_deduplicate/-dynamic  ld64 defaults we already do
            //   -lto_library/-mllvm                 LTO plumbing, one argument each
            "-dead_strip" => dead_strip = true,
            "-demangle" | "-no_deduplicate" | "-dynamic"
            | "-no_dead_strip_inits_and_terms" | "-search_paths_first" => {}
            // Room reserved between the load commands and the first section,
            // so install_name_tool can rewrite an install name to a LONGER
            // path in place. Without it that rewrite fails, which is what
            // Homebrew's relocation step and most macOS packaging do.
            //
            // ld64 reads the size as HEXADECIMAL, with or without an 0x
            // prefix: `-headerpad 20` reserves 32 bytes, not 20.
            "-headerpad" => {
                let v = next(arg)?.to_string();
                let t = v.strip_prefix("0x").or_else(|| v.strip_prefix("0X")).unwrap_or(&v);
                headerpad = Some(
                    u64::from_str_radix(t, 16)
                        .map_err(|_| anyhow::anyhow!("-headerpad {v}: not a hexadecimal size"))?,
                );
            }
            "-headerpad_max_install_names" => headerpad_max = true,
            // The LTO library BELONGS to the compiler that produced the
            // bitcode — bitcode is only compatible with its own vintage — so
            // the path the driver gives is the one to use.
            "-lto_library" => lto_library = Some(PathBuf::from(next(arg)?)),
            "-mllvm" | "-final_output" | "-object_path_lto"
            // -dylib_file <install_name:path> only redirects where a dylib is
            // READ from at link time; nothing about it reaches the output.
            | "-dylib_file"
            // LTO cache location, and diagnostics that print to stderr rather
            // than changing the image.
            | "-cache_path_lto" | "-add_ast_path" => {
                let _ = next(arg)?;
            }
            // Diagnostics: these ask the linker to REPORT more, not to build
            // anything different.
            // -arch_multiple only asks the linker to PREFIX its diagnostics
            // with the architecture, because the driver is running it once
            // per arch and lipo'ing the results. It is passed on every
            // multi-architecture link and on no other, which is how a flag
            // audit driven by single-arch builds missed it entirely.
            "-arch_multiple"
            | "-warn_unused_dylibs"
            | "-print_statistics" | "-no_warn_duplicate_libraries"
            | "-warn_duplicate_libraries" => {}
            // Two-level namespace is what bald already emits (MH_TWOLEVEL).
            "-twolevel_namespace" => {}
            // A flat namespace means dyld resolves by name across all images
            // rather than by (image, name). bald cannot record which dylib to
            // bind against for a name it did not find, which is exactly what
            // flat lookup asks for, so the treatment is the same one
            // `-undefined dynamic_lookup` gets.
            "-flat_namespace" => {
                flat_namespace = true;
                undefined_dynamic = true;
            }
            // What to do with a symbol no input defines and no dylib exports.
            //   error          the default: fail the link
            //   dynamic_lookup bind it at RUNTIME by flat lookup — how every
            //                  Python C extension is linked, since the symbols
            //                  it calls live in the interpreter that loads it
            //   suppress/warning  ld64 accepts these only with -flat_namespace,
            //                  and both mean "do not fail"; same treatment
            "-undefined" | "--undefined-treatment" => {
                let t = next(arg)?.to_string();
                match t.as_str() {
                    "error" => undefined_dynamic = false,
                    "dynamic_lookup" | "suppress" | "warning" => undefined_dynamic = true,
                    other => bail!("unknown -undefined treatment: {other}"),
                }
            }
            // Dylib versions, recorded in LC_ID_DYLIB. CMake passes both for
            // every versioned shared library it builds, so erroring on them
            // fails the link of any such project.
            // The clang driver spells these with a -dylib_ prefix when it
            // passes them on: `-compatibility_version` on the command line
            // arrives at the linker as `-dylib_compatibility_version`. Only
            // the bare forms were handled, so every driver-built versioned
            // dylib — which is how a Makefile or CMake builds one — failed.
            "-compatibility_version" | "-dylib_compatibility_version" => compatibility_version = Some(parse_dylib_version(next(arg)?)?),
            "-current_version" | "-dylib_current_version" => current_version = Some(parse_dylib_version(next(arg)?)?),
            // Export nothing: the same mechanism as an empty -exported_symbols_list.
            "-no_exported_symbols" => exported_symbols = Some(Vec::new()),
            // Xcode passes -dependency_info on every link and reads the file
            // back to decide what to rebuild. See `write_dependency_info`.
            "-dependency_info" => dependency_info = Some(PathBuf::from(next(arg)?)),
            // -sectcreate <segment> <section> <file>: put a file's bytes in the
            // output as a section of their own. This is how a macOS command
            // line tool carries its Info.plist (__TEXT,__info_plist), which
            // codesigning and entitlements read back out of the binary.
            // -sectalign <segment> <section> <alignment>: raise a section's
            // alignment. Ignoring it would UNDER-align, which is the one
            // direction that can break a program, so it is honoured rather
            // than consumed.
            "-sectalign" => {
                let seg = next(arg)?.to_string();
                let sect = next(arg)?.to_string();
                let v = next(arg)?.to_string();
                let n = match v.strip_prefix("0x").or_else(|| v.strip_prefix("0X")) {
                    Some(hex) => u64::from_str_radix(hex, 16).ok(),
                    None => v.parse::<u64>().ok(),
                }
                .ok_or_else(|| anyhow::anyhow!("-sectalign {seg},{sect}: bad alignment {v}"))?;
                if n == 0 || !n.is_power_of_two() {
                    bail!("-sectalign {seg},{sect}: alignment {v} is not a power of two");
                }
                sectalign.push((seg, sect, n.trailing_zeros()));
            }
            // -segprot <segment> <maxprot> <initprot>: override a segment's
            // protections, each spelled as some of "rwx" (or "-"/"none" for
            // no access). Used to make a -sectcreate'd blob non-writable, or
            // to keep one writable that would otherwise not be.
            // -alias <symbol> <alias>: a second external name for the same
            // address. Used to publish a compatibility name for a function
            // without emitting the code twice.
            "-alias" => {
                let real = next(arg)?.to_string();
                let as_ = next(arg)?.to_string();
                aliases.push((real, as_));
            }
            "-segprot" => {
                let seg = next(arg)?.to_string();
                let mx = parse_prot(next(arg)?)?;
                let ip = parse_prot(next(arg)?)?;
                segprot.push((seg, mx, ip));
            }
            "-sectcreate" | "-segcreate" => {
                let seg = next(arg)?.to_string();
                let sect = next(arg)?.to_string();
                let path = PathBuf::from(next(arg)?);
                sectcreate.push((seg, sect, path));
            }
            // Consuming the argument matters as much as honouring it: left
            // unhandled, the FILE became the first input, and since format
            // dispatch reads the first input's magic, a Mach-O link silently
            // routed to the ELF backend and failed as "cannot find -lSystem
            // (searched 0 directories)".
            "-exported_symbols_list" => {
                let path = next(arg)?.to_string();
                note_aux_file(&path);
                let text = std::fs::read_to_string(&path).map_err(|e| {
                    anyhow::anyhow!("cannot read -exported_symbols_list {path}: {e}")
                })?;
                // Fold the CONTENT in, like a version script: editing the list
                // changes the output while the command line stays identical.
                aux_hash = aux_hash.rotate_left(9) ^ fnv1a(text.as_bytes());
                exported_symbols = Some(
                    text.lines()
                        .map(|l| l.split('#').next().unwrap_or("").trim())
                        .filter(|l| !l.is_empty())
                        .map(str::to_string)
                        .collect(),
                );
            }
            // The mirror of -exported_symbols_list: these names are the ones
            // that must NOT be external. Ignoring it exported exactly what
            // the caller asked to hide.
            "-unexported_symbols_list" => {
                let path = next(arg)?.to_string();
                note_aux_file(&path);
                let text = std::fs::read_to_string(&path).map_err(|e| {
                    anyhow::anyhow!("cannot read -unexported_symbols_list {path}: {e}")
                })?;
                aux_hash = aux_hash.rotate_left(11) ^ fnv1a(text.as_bytes());
                unexported_symbols = Some(
                    text.lines()
                        .map(|l| l.split('#').next().unwrap_or("").trim())
                        .filter(|l| !l.is_empty())
                        .map(str::to_string)
                        .collect(),
                );
            }
            // Symbol layout order, used to put startup code together so a
            // launch touches fewer pages. Each line names a symbol, optionally
            // prefixed with an architecture and/or the object it came from:
            //   _main / arm64:_main / foo.o:_main / arm64:foo.o:_main
            // bald keys on the symbol alone, so a file that distinguishes
            // architectures orders more than it meant to — harmless, since the
            // names that do not exist in this link are simply not found.
            "-order_file" => {
                let path = next(arg)?.to_string();
                note_aux_file(&path);
                let text = std::fs::read_to_string(&path)
                    .map_err(|e| anyhow::anyhow!("cannot read -order_file {path}: {e}"))?;
                aux_hash = aux_hash.rotate_left(13) ^ fnv1a(text.as_bytes());
                order_file = Some(
                    text.lines()
                        .map(|l| l.split('#').next().unwrap_or("").trim())
                        .filter(|l| !l.is_empty())
                        .map(|l| l.rsplit(':').next().unwrap_or(l).trim().to_string())
                        .filter(|l| !l.is_empty())
                        .collect(),
                );
            }
            "-no_fixup_chains" => no_fixup_chains = true,
            "-fixup_chains" => no_fixup_chains = false,
            "-ignore_optimization_hints" => ignore_optimization_hints = true,
            "-rpath" | "--rpath" => rpath.push(next(arg)?.to_string()),
            // -R is two flags wearing one name: an existing file is
            // --just-symbols, anything else (a directory, or a path that is
            // not there yet) is an rpath. That is ld's own rule, decided by
            // one stat.
            "-R" => {
                let v = next(arg)?.to_string();
                let path = Path::new(&v);
                if path.is_file() {
                    just_symbols.push(v);
                } else {
                    rpath.push(v);
                }
            }
            "--just-symbols" => just_symbols.push(next(arg)?.to_string()),
            s if s.starts_with("--just-symbols=") => {
                just_symbols.push(s["--just-symbols=".len()..].to_string())
            }
            "--version-script" => {
                load_version_script(next(arg)?, &mut version_text, &mut aux_hash)?
            }
            // Both families feed one list; only --dynamic-list* also makes a
            // shared library bind its unlisted exports directly.
            "--dynamic-list" => {
                load_dynamic_list(next(arg)?, &mut dynamic_list, &mut aux_hash)?;
                dynamic_list_symbolic = true;
                dynamic_list_explicit = true;
            }
            "--dynamic-list-data" => {
                dynamic_list.get_or_insert_with(Default::default).add_all_data();
                dynamic_list_symbolic = true;
                dynamic_data = true;
            }
            "--dynamic-list-cpp-new" => {
                dynamic_list.get_or_insert_with(Default::default).add_cpp_new();
                dynamic_list_symbolic = true;
                dynamic_list_explicit = true;
            }
            "--dynamic-list-cpp-typeinfo" => {
                dynamic_list
                    .get_or_insert_with(Default::default)
                    .add_cpp_typeinfo();
                dynamic_list_symbolic = true;
                dynamic_list_explicit = true;
            }
            "--export-dynamic-symbol" => {
                let pattern = next(arg)?;
                dynamic_list
                    .get_or_insert_with(Default::default)
                    .add_str(pattern);
                dynamic_list_explicit = true;
            }
            "--export-dynamic-symbol-list" => {
                load_dynamic_list(next(arg)?, &mut dynamic_list, &mut aux_hash)?;
                dynamic_list_explicit = true;
            }
            s if s.starts_with("--unresolved-symbols=") => {
                unresolved = parse_unresolved(&s["--unresolved-symbols=".len()..])?
            }
            "--no-undefined-version" => no_undefined_version = true,
            "--undefined-version" => no_undefined_version = false,
            "--wrap" => wrap.push(next(arg)?.to_string()),
            // -rpath-link only affects link-time DSO resolution (not recorded in
            // the output); our -L search already covers that, so consume + ignore.
            "-rpath-link" | "--rpath-link" => {
                next(arg)?;
            }
            "--enable-new-dtags" | "--disable-new-dtags" => {} // we always emit DT_RUNPATH
            // Static PIE: no PT_INTERP is emitted anyway when no DSO is on
            // the link line, so this is naturally satisfied.
            "--no-dynamic-linker" => {}
            "-Bsymbolic" => bsymbolic = Bsymbolic::All,
            "-Bsymbolic-functions" => bsymbolic = Bsymbolic::Functions,
            "--Bsymbolic-non-weak" | "-Bsymbolic-non-weak" => bsymbolic = Bsymbolic::NonWeak,
            "--Bsymbolic-non-weak-functions" | "-Bsymbolic-non-weak-functions" => {
                bsymbolic = Bsymbolic::NonWeakFunctions
            }
            "--no-undefined" | "-no-undefined" => z.no_undefined = true,
            s if s.starts_with("--section-start=") => {
                section_start.push(parse_section_start(&s["--section-start=".len()..])?)
            }
            // -Ttext/-Tdata/-Tbss name the same request for the three
            // sections a bare-metal link usually places by hand.
            s if s.starts_with("-Ttext=")
                || s.starts_with("-Tdata=")
                || s.starts_with("-Tbss=") =>
            {
                let (which, addr) = s.split_once('=').unwrap();
                section_start.push((format!(".{}", &which[2..]), parse_address(addr)?));
            }
            s if s.starts_with("--spare-dynamic-tags=") => {
                let value = &s["--spare-dynamic-tags=".len()..];
                spare_dynamic_tags = value
                    .parse()
                    .map_err(|_| anyhow::anyhow!("cannot parse --spare-dynamic-tags={value}"))?;
            }
            "--build-id" => build_id = Some(BuildId::Hash(20)),
            "--warn-unresolved-symbols" => undef_action = UndefAction::Warn,
            "--error-unresolved-symbols" => undef_action = UndefAction::Fail,
            // Keeping the output takes precedence over downgrading the
            // report: both keep linking, and this one says the error text
            // stands.
            "--noinhibit-exec" => undef_action = UndefAction::ReportOnly,
            "--allow-shlib-undefined" => allow_shlib_undefined = true,
            "--no-allow-shlib-undefined" => allow_shlib_undefined = false,
            s if s.starts_with("--orphan-handling=") => {
                orphan_handling = parse_orphan_handling(&s["--orphan-handling=".len()..])?
            }
            "--orphan-handling" => orphan_handling = parse_orphan_handling(next(arg)?)?,
            s if s.starts_with("--dependency-file=") => {
                dependency_file = Some(PathBuf::from(&s["--dependency-file=".len()..]))
            }
            "--dependency-file" => dependency_file = Some(PathBuf::from(next(arg)?.to_string())),
            // Audit and filter libraries: names the loader acts on, carried
            // into .dynamic and nothing more.
            "--audit" | "-P" => audit.push(next(arg)?.to_string()),
            s if s.starts_with("--audit=") => audit.push(s["--audit=".len()..].to_string()),
            "--depaudit" => depaudit.push(next(arg)?.to_string()),
            s if s.starts_with("--depaudit=") => {
                depaudit.push(s["--depaudit=".len()..].to_string())
            }
            // `--filter` only: `-F` is ld's short form for it, but it is also
            // ld64's framework search path, which the Mach-O side of this
            // linker takes and drivers pass far more often.
            "--filter" => filter.push(next(arg)?.to_string()),
            s if s.starts_with("--filter=") => filter.push(s["--filter=".len()..].to_string()),
            "--auxiliary" | "-f" => auxiliary.push(next(arg)?.to_string()),
            s if s.starts_with("--auxiliary=") => {
                auxiliary.push(s["--auxiliary=".len()..].to_string())
            }
            // Executable stacks and RWX segments: ld warns about both by
            // default, and so does bald. The error forms make them fatal.
            "--warn-execstack" | "--warn-execstack-objects" => warn_execstack = true,
            "--no-warn-execstack" => warn_execstack = false,
            "--error-execstack" => {
                warn_execstack = true;
                error_execstack = true;
            }
            "--no-error-execstack" => error_execstack = false,
            "--warn-rwx-segments" => warn_rwx_segments = true,
            "--no-warn-rwx-segments" => warn_rwx_segments = false,
            "--error-rwx-segments" => {
                warn_rwx_segments = true;
                error_rwx_segments = true;
            }
            "--no-error-rwx-segments" => error_rwx_segments = false,
            // lld/mold spellings a build may reach for. Implemented:
            "--print-icf-sections" => print_icf_sections = true,
            "--no-print-icf-sections" => print_icf_sections = false,
            "--keep-unique" => keep_unique.push(next(arg)?.to_string()),
            s if s.starts_with("--keep-unique=") => {
                keep_unique.push(s["--keep-unique=".len()..].to_string())
            }
            s if s.starts_with("--spare-program-headers=") => {
                spare_program_headers = parse_u64(&s["--spare-program-headers=".len()..])
                    .map_err(|_| anyhow::anyhow!("{s}: bad count"))?;
            }
            "--no-rosegment" => rosegment = false,
            "--rosegment" => rosegment = true,
            // Accepted because they describe what bald already does, or ask
            // for codegen the compiler's plugin owns: the diagnostics are
            // plain text either way, RELATIVE addends are always written in
            // place, and ICF never folds data (so being allowed to is moot).
            "--color-diagnostics" | "--no-color-diagnostics"
            | "--apply-dynamic-relocs" | "--no-apply-dynamic-relocs"
            | "--ignore-data-address-equality" => {}
            "--warn-symbol-ordering" => warn_symbol_ordering = true,
            "--no-warn-symbol-ordering" => warn_symbol_ordering = false,
            "--symbol-ordering-file" => symbol_order = read_symbol_list(next(arg)?)?,
            s if s.starts_with("--symbol-ordering-file=") => {
                symbol_order = read_symbol_list(&s["--symbol-ordering-file=".len()..])?
            }
            s if s.starts_with("--color-diagnostics=")
                || s.starts_with("--lto-O")
                || s.starts_with("--lto=")
                || s.starts_with("--lto-partitions=")
                || s.starts_with("--thinlto-") => {}
            // Deliberately disturb the order of input sections within their
            // output section: what a build does to find code that depends on
            // a layout nothing promised.
            "--reverse-sections" => section_order = SectionOrder::Reverse,
            "--shuffle-sections" => section_order = SectionOrder::Shuffle(0),
            s if s.starts_with("--shuffle-sections=") => {
                section_order = SectionOrder::Shuffle(
                    parse_u64(&s["--shuffle-sections=".len()..])
                        .map_err(|_| anyhow::anyhow!("{s}: bad seed"))?,
                )
            }
            // --compress-sections=<glob>=<zlib|zstd|none>: the general form
            // of --compress-debug-sections. Last matching rule wins, as in
            // lld.
            s if s.starts_with("--compress-sections=") => {
                compress_rules.push(parse_compress_rule(&s["--compress-sections=".len()..])?)
            }
            "--compress-sections" => {
                compress_rules.push(parse_compress_rule(next(arg)?)?)
            }
            // Diagnostics that write a file of their own. None of them
            // changes the output; all of them answer a question about the
            // link that only the linker can answer.
            "--time-trace" => time_trace_on = true,
            s if s.starts_with("--time-trace=") => {
                time_trace_on = true;
                time_trace = Some(PathBuf::from(&s["--time-trace=".len()..]));
            }
            "--time-trace-file" => {
                time_trace_on = true;
                time_trace = Some(PathBuf::from(next(arg)?.to_string()));
            }
            s if s.starts_with("--time-trace-file=") => {
                time_trace_on = true;
                time_trace = Some(PathBuf::from(&s["--time-trace-file=".len()..]));
            }
            "--time-trace-granularity" => {
                time_trace_granularity = parse_u64(next(arg)?)
                    .map_err(|e| anyhow::anyhow!("--time-trace-granularity: {e}"))?;
            }
            s if s.starts_with("--time-trace-granularity=") => {
                time_trace_granularity = parse_u64(&s["--time-trace-granularity=".len()..])
                    .map_err(|e| anyhow::anyhow!("--time-trace-granularity: {e}"))?;
            }
            "--print-archive-stats" => {
                print_archive_stats = Some(PathBuf::from(next(arg)?.to_string()))
            }
            s if s.starts_with("--print-archive-stats=") => {
                print_archive_stats = Some(PathBuf::from(&s["--print-archive-stats=".len()..]))
            }
            "--why-extract" => why_extract = Some(PathBuf::from(next(arg)?.to_string())),
            s if s.starts_with("--why-extract=") => {
                why_extract = Some(PathBuf::from(&s["--why-extract=".len()..]))
            }
            "--print-symbol-counts" => {
                print_symbol_counts = Some(PathBuf::from(next(arg)?.to_string()))
            }
            s if s.starts_with("--print-symbol-counts=") => {
                print_symbol_counts = Some(PathBuf::from(&s["--print-symbol-counts=".len()..]))
            }
            "--separate-debug-file" => separate_debug_on = true,
            s if s.starts_with("--separate-debug-file=") => {
                separate_debug_on = true;
                separate_debug_file = Some(PathBuf::from(&s["--separate-debug-file=".len()..]));
            }
            "--reproduce" => reproduce = Some(PathBuf::from(next(arg)?.to_string())),
            s if s.starts_with("--reproduce=") => {
                reproduce = Some(PathBuf::from(&s["--reproduce=".len()..]))
            }
            "--gdb-index" => gdb_index = true,
            "--no-gdb-index" => gdb_index = false,
            "--why-live" => why_live.push(next(arg)?.to_string()),
            s if s.starts_with("--why-live=") => {
                why_live.push(s["--why-live=".len()..].to_string())
            }
            "--relocatable-merge-sections" => bail!(
                "--relocatable-merge-sections is not implemented: it would merge \
                 SHF_MERGE sections in a -r output, which spends granularity the \
                 final link cannot get back"
            ),
            "--detect-odr-violations" => bail!(
                "--detect-odr-violations is not implemented: it compares the debug \
                 info of duplicate definitions, which is a check on the compiler's \
                 output rather than on the link"
            ),
            // --start-lib/--end-lib: the objects between them join the link
            // the way archive members do — only if they resolve something.
            // rustc's lld invocations bracket rlib objects this way.
            "--start-lib" => lazy_objects = true,
            "--end-lib" => lazy_objects = false,
            "-N" | "--omagic" => magic = Magic::OMagic,
            "-n" | "--nmagic" => magic = Magic::NMagic,
            "--no-omagic" => magic = Magic::Normal,
            // -Bgroup: the loader resolves this object's references inside
            // its own dependency group first.
            "-Bgroup" => z.flags.dt_flags_1 |= bald_elf::DF_1_GROUP,
            // A linker optimization level; bald has one setting, its best.
            "-O" => {
                next("-O")?;
            }
            s if s.starts_with("-O") && s.len() > 2 && s[2..].bytes().all(|b| b.is_ascii_digit()) => {}
            "--accept-unknown-input-arch" | "--no-accept-unknown-input-arch"
            | "--enable-non-contiguous-regions-warnings" | "--disable-multiple-abs-defs" => {}
            "--target-help" => {
                println!("bald: no target-specific options; see --help");
                std::process::exit(0);
            }
            "-w" | "--no-warnings" => no_warnings = true,
            "--verbose" => verbose = true,
            s if s.starts_with("--verbose=") => verbose = true,
            // --gc-sections normally keeps a shared library's exports alive;
            // this asks for the same in an executable.
            "--gc-keep-exported" => gc_keep_exported = true,
            "--ignore-unresolved-symbol" => {
                ignore_unresolved.push(next(arg)?.to_string())
            }
            s if s.starts_with("--ignore-unresolved-symbol=") => {
                ignore_unresolved.push(s["--ignore-unresolved-symbol=".len()..].to_string())
            }
            // -d/-dc/-dp: allocate commons even in a link that would leave
            // them tentative. bald's own spelling is
            // --force-common-allocation.
            "--default-symver" => default_symver = true,
            "-d" | "-dc" | "-dp" | "--define-common" => force_common = true,
            "--no-define-common" => inhibit_common = true,
            // The default: locals are kept unless -X/-x says otherwise.
            "--discard-none" => {}
            // ld's other spelling for --dynamic-linker.
            "-I" => dynamic_linker = next("-I")?.to_string(),
            s if s.starts_with("-I") && s.len() > 2 => dynamic_linker = s[2..].to_string(),
            // The format this link would write. bald takes the architecture
            // from the objects, which are not open yet, so this is the
            // default — the target it was built for — as ld's is.
            "--print-output-format" => {
                println!(
                    "{}",
                    if cfg!(target_arch = "aarch64") {
                        "elf64-littleaarch64"
                    } else if cfg!(target_arch = "riscv64") {
                        "elf64-littleriscv"
                    } else {
                        "elf64-x86-64"
                    }
                );
                std::process::exit(0);
            }
            "--print-sysroot" => {
                println!("{}", sysroot.as_deref().unwrap_or(Path::new("")).display());
                std::process::exit(0);
            }
            "--print-gc-sections" => print_gc_sections = true,
            "--no-print-gc-sections" => print_gc_sections = false,
            "--fatal-warnings" => fatal_warnings = true,
            "--no-fatal-warnings" => fatal_warnings = false,
            "--retain-symbols-file" => retain_symbols = Some(read_symbol_list(next(arg)?)?),
            s if s.starts_with("--retain-symbols-file=") => {
                retain_symbols = Some(read_symbol_list(&s["--retain-symbols-file=".len()..])?)
            }
            s if s.starts_with("--package-metadata=") => {
                let json = &s["--package-metadata=".len()..];
                check_package_metadata(json)?;
                package_metadata = Some(json.to_string());
            }
            "--package-metadata" => {
                let json = next("--package-metadata")?.to_string();
                check_package_metadata(&json)?;
                package_metadata = Some(json);
            }
            "--eh-frame-hdr" => eh_frame_hdr = true,
            "--no-eh-frame-hdr" => eh_frame_hdr = false,
            "-nostdlib" => no_default_libraries = true,
            "--start-group" | "--end-group" | "-(" | "-)"
            // -X/--discard-locals and -x/--discard-all prune compiler-temporary
            // local symbols from the output symtab; accepted, not yet acted on.
            // -X discards the compiler's temporary locals, which bald already
            // never emits (`L`/`l`-prefixed names are filtered at the source).
            | "-X" | "--discard-locals" | "-discard-locals" => {}
            // -x discards ALL local symbols. That is a real change to the
            // output and was being dropped: ld64 emitted 4 symbols where bald
            // emitted 6 on the same link.
            "-x" | "--discard-all" | "-discard-all" => discard_locals = true,
            // Linker emulation. bald infers the target from the input objects,
            // so -m is only checked against the arches it supports (in either
            // the `-m <emu>` or joined `-m<emu>` spelling).
            "-m" => check_emulation(next("-m")?)?,
            s if s.starts_with("-m") && s.len() > 2 => check_emulation(&s[2..])?,
            "-z" => handle_z(next("-z")?, &mut z)?,
            // Glued -z form (`-znoexecstack`) some drivers emit.
            s if s.starts_with("-z") && s.len() > 2 => handle_z(&s[2..], &mut z)?,
            "--pack-dyn-relocs" => match next(arg)? {
                "relr" => z.pack_relative_relocs = true,
                "none" => z.pack_relative_relocs = false,
                other => bail!("unsupported --pack-dyn-relocs mode: {other}"),
            },
            s if s.starts_with("--pack-dyn-relocs=") => match &s["--pack-dyn-relocs=".len()..] {
                "relr" => z.pack_relative_relocs = true,
                "none" => z.pack_relative_relocs = false,
                other => bail!("unsupported --pack-dyn-relocs mode: {other}"),
            },
            "-u" | "--undefined" | "--require-defined" => undefined.push(next(arg)?.to_string()),
            "--exclude-libs" => {
                let v = next(arg)?;
                exclude_libs.extend(v.split([',', ':']).map(str::to_string));
            }
            "-init" | "--init" => init = Some(next(arg)?.to_string()),
            "-fini" | "--fini" => fini = Some(next(arg)?.to_string()),
            "--incremental" => incremental = true,
            "--no-incremental" | "--incremental-full" => incremental = false,
            "-Map" | "--Map" => map_file = Some(PathBuf::from(next(arg)?)),
            "-M" | "--print-map" => print_map = true,
            // ld64 and GNU ld both spell "name each input as it is read" -t.
            "-t" | "--trace" => trace = true,
            // ld64: name the symbol that pulled each archive member in.
            "-why_load" | "-whyload" => why_load = true,
            "-r" | "--relocatable" | "-i" => relocatable = true,
            "--allow-multiple-definition" | "-z,muldefs" => z.allow_multiple_def = true,
            "--defsym" => match parse_defsym(next(arg)?)? {
                (n, DefsymRhs::Abs(v)) => defsyms.push((n, v)),
                (n, DefsymRhs::Alias(a)) => defsym_aliases.push((n, a)),
            },
            "-plugin" => plugin = Some(next("-plugin")?.to_string()),
            "--sysroot" => sysroot = Some(PathBuf::from(next(arg)?)),
            "-dynamic-linker" | "--dynamic-linker" => dynamic_linker = next(arg)?.to_string(),
            // Relaxation, on by default on riscv64 and off everywhere else
            // because nothing else relaxes.
            "--relax" => relax = true,
            "--no-relax" => relax = false,
            "--relax-gp" => relax_gp = true,
            "--no-relax-gp" => relax_gp = false,
            "--as-needed" => as_needed = true,
            "--no-as-needed" => as_needed = false,
            "--whole-archive" => whole_archive = true,
            "--no-whole-archive" => whole_archive = false,
            "--push-state" | "--pop-state" | "--fix-cortex-a53-843419" | "-EL" => {}
            // Accepted no-ops: warnings, common-symbol sorting, relaxation
            // toggles, and the linker optimization level don't change the
            // correctness of bald's output, only diagnostics or micro-layout.
            "--warn-common" | "--no-warn-common" | "--warn-once"
            | "--no-warn-mismatch" | "--sort-common"
            | "--no-add-needed" | "--no-copy-dt-needed-entries"
            | "--no-ld-generated-unwind-info"
            // Advisory too: these ask the linker to trade memory for speed,
            // to size a hash table, or to keep doing what bald already does.
            // None of them changes the output, and refusing one fails a
            // build for nothing.
            | "--no-keep-memory" | "--keep-memory" | "--reduce-memory-overheads"
            | "--strip-discarded" | "--no-strip-discarded" | "-Bno-symbolic"
            | "--warn-backrefs" | "--no-warn-backrefs"
            | "--no-warn-search-mismatch"
            // Diagnostics for conditions bald cannot produce or does not
            // detect: a text relocation (refused outright), an alternate
            // machine, a global constructor count, a section-alignment
            // mismatch, a second GP value.
            | "--warn-textrel" | "--warn-alternate-em" | "--warn-constructors"
            | "--warn-section-align" | "--warn-multiple-gp"
            // Compatibility spellings from other linkers' command lines that
            // describe what bald does anyway, or ask for nothing it can act
            // on: a.out archive selection, SunOS assertions, the small-data
            // threshold on architectures with no small data, the driver's own
            // -fuse-ld/-flto leaking through, debug flags ld also ignores.
            | "-g" | "-Qy" | "-qmagic" | "--support-old-code" | "--traditional-format"
            // PE output is NX-compatible unconditionally.
            | "--nxcompat"
            | "--ld-generated-unwind-info" | "--map-whole-files" | "--no-map-whole-files"
            | "--ctf-share-types" | "--ctf-variables" | "--no-ctf-variables"
            | "--print-map-locals" | "--no-print-map-locals"
            | "--print-map-discarded" | "--no-print-map-discarded"
            // bald prints symbol names exactly as they appear, so
            // --no-demangle describes it and --demangle asks for a
            // presentation it does not do.
            | "--demangle" | "--no-demangle"
            // ld runs a helper on certain errors to suggest a package to
            // install; bald reports the error itself and stops there.
            | "--error-handling-script" => {}
            s if s.starts_with("--error-handling-script=")
                || s.starts_with("--max-cache-size=")
                || s.starts_with("-flto")
                || s.starts_with("-fuse-ld=")
                || s.starts_with("--demangle=") => {}
            // -a archive|shared|default: HP-UX's spelling of -Bstatic and
            // -Bdynamic, and positional in the same way.
            "-a" => match next("-a")? {
                "archive" => link_static = true,
                "shared" | "default" => link_static = false,
                other => bail!("-a {other}: expected archive, shared or default"),
            },
            // An a.out architecture name, a SunOS assertion, a small-data
            // threshold, a SunOS default search path: values with nothing to
            // act on here, consumed so the flag does not eat an input file.
            "-A" | "--architecture" | "-assert" | "-G" | "--gpsize" | "-Y" => {
                next(arg)?;
            }
            // Refused by name rather than ignored: each of these changes what
            // the link produces or which files it reads, and doing nothing
            // about it would be the wrong answer rather than a smaller one.
            // Refused by name, each for its own reason, because each would
            // change what the link produces.
            "-c" | "--mri-script" => bail!(
                "{arg} is not implemented: MRI is a second script language, \
                 and bald speaks ld's"
            ),
            "-EB" => bail!(
                "-EB is not implemented: bald's targets are little-endian, and a \
                 big-endian image would need every writer to know it"
            ),
            "--embedded-relocs" | "--task-link" | "-Ur" => bail!(
                "{arg} is not implemented: an a.out-era feature with no ELF meaning"
            ),
            "--force-group-allocation" => bail!(
                "--force-group-allocation is not implemented: it would keep a \
                 section group's members separate in -r output, which changes \
                 what a later link sees"
            ),
            "--default-imported-symver" => bail!(
                "--default-imported-symver is not implemented: it versions symbols \
                 IMPORTED from a library that has no version definitions, and \
                 guessing which version to name would be worse than saying so"
            ),
            "--version-exports-section" => bail!(
                "{arg} is not implemented: bald does not emit a PE export-version section"
            ),
            "--enable-non-contiguous-regions" => bail!(
                "--enable-non-contiguous-regions is not implemented: it lets an \
                 output section spill from a full MEMORY region into the next one, \
                 which changes where code lands"
            ),
            "--split-by-file" | "--split-by-reloc" => bail!(
                "{arg} is not implemented: it splits an output section once it \
                 exceeds a size or relocation count, for targets whose relocation \
                 tables cannot address more, and none of bald's can"
            ),
            // --unique=PATTERN: every input section matching the pattern
            // gets an output section of its own. (The bare form is about
            // orphan sections, which mean something else without a default
            // script — refused above rather than guessed at.)
            s if s.starts_with("--unique=") => unique = Some(s["--unique=".len()..].to_string()),
            // Bare --unique is about orphan sections: the ones no script
            // named. It is not the same as `--unique=*`, which would give
            // every `.text.foo` an output section of its own.
            "--unique" => unique_orphans = true,
            // ---- lld spellings that carry their value in the next
            // argument. bald had the `=` forms; a build line written for lld
            // may use either.
            // lld's separated-value spellings of options bald had only with
            // `=`, and its own name for the image base.
            "--image-base" => {
                image_base = Some(parse_address(next(arg)?)?);
            }
            s if s.starts_with("--image-base=") => {
                image_base = Some(parse_address(&s["--image-base=".len()..])?);
            }
            // The separated spellings of options bald had only with `=`.
            "--lto" => {
                next(arg)?;
            }
            "--plugin-opt" | "-plugin-opt" => plugin_opts.push(next(arg)?.to_string()),
            // GNU's tuning knobs for tables and caches bald sizes itself.
            "--hash-size" | "--max-cache-size" => {
                next(arg)?;
            }
            s if s.starts_with("--max-cache-size=") => {}
            "--remap-inputs-file" => {
                let path = next(arg)?;
                read_remap_file(path, &mut remap_inputs, &mut aux_hash)?;
            }
            "-Ttext" | "-Tdata" | "-Tbss" => {
                let addr = parse_address(next(arg)?)?;
                section_start.push((format!(".{}", &arg[2..]), addr));
            }
            s if s.starts_with("--no-lto-") => {}
            "--hash-style" => hash_style = parse_hash_style(next(arg)?)?,
            "--section-start" => section_start.push(parse_section_start(next(arg)?)?),
            "--unresolved-symbols" => unresolved = parse_unresolved(next(arg)?)?,
            "--undefined-glob" => undefined_glob.push(next(arg)?.to_string()),
            s if s.starts_with("--undefined-glob=") => {
                undefined_glob.push(s["--undefined-glob=".len()..].to_string())
            }
            "--error-limit" => {
                error_limit = parse_u64(next(arg)?).map_err(|e| anyhow::anyhow!("--error-limit: {e}"))? as usize
            }
            s if s.starts_with("--error-limit=") => {
                error_limit = parse_u64(&s["--error-limit=".len()..])
                    .map_err(|e| anyhow::anyhow!("--error-limit: {e}"))? as usize
            }
            // ---- semantics bald can carry out
            "--no-allow-multiple-definition" => z.allow_multiple_def = false,
            "--no-nmagic" => magic = Magic::Normal,
            "--dependent-libraries" => dependent_libraries = true,
            "--no-dependent-libraries" => dependent_libraries = false,
            "--gnu-unique" => gnu_unique = true,
            "--no-gnu-unique" => gnu_unique = false,
            "--use-android-relr-tags" => android_relr_tags = true,
            "--no-use-android-relr-tags" => android_relr_tags = false,
            "--android-memtag-heap" => memtag_heap = true,
            "--no-android-memtag-heap" => memtag_heap = false,
            "--android-memtag-stack" => memtag_stack = true,
            "--no-android-memtag-stack" => memtag_stack = false,
            "--android-memtag-mode" => memtag_mode = Some(parse_memtag_mode(next(arg)?)?),
            s if s.starts_with("--android-memtag-mode=") => {
                memtag_mode = Some(parse_memtag_mode(&s["--android-memtag-mode=".len()..])?)
            }
            "--execute-only" => execute_only = true,
            "--no-execute-only" => execute_only = false,
            "--save-temps" => save_temps = true,
            // ---- PE/COFF options.
            "--stack" => {
                let (reserve, commit) = parse_pe_size_pair(next(arg)?, "--stack")?;
                pe_stack_reserve = reserve;
                if let Some(commit) = commit {
                    pe_stack_commit = commit;
                }
            }
            s if s.starts_with("--stack=") => {
                let (reserve, commit) = parse_pe_size_pair(&s["--stack=".len()..], "--stack")?;
                pe_stack_reserve = reserve;
                if let Some(commit) = commit {
                    pe_stack_commit = commit;
                }
            }
            "--heap" => {
                let (reserve, commit) = parse_pe_size_pair(next(arg)?, "--heap")?;
                pe_heap_reserve = reserve;
                if let Some(commit) = commit {
                    pe_heap_commit = commit;
                }
            }
            s if s.starts_with("--heap=") => {
                let (reserve, commit) = parse_pe_size_pair(&s["--heap=".len()..], "--heap")?;
                pe_heap_reserve = reserve;
                if let Some(commit) = commit {
                    pe_heap_commit = commit;
                }
            }
            "--file-alignment" => {
                pe_file_alignment = parse_pe_alignment(next(arg)?, "--file-alignment")?;
            }
            s if s.starts_with("--file-alignment=") => {
                pe_file_alignment =
                    parse_pe_alignment(&s["--file-alignment=".len()..], "--file-alignment")?;
            }
            "--section-alignment" => {
                pe_section_alignment = parse_pe_alignment(next(arg)?, "--section-alignment")?;
            }
            s if s.starts_with("--section-alignment=") => {
                pe_section_alignment = parse_pe_alignment(
                    &s["--section-alignment=".len()..],
                    "--section-alignment",
                )?;
            }
            "--major-os-version" => {
                pe_os_version.0 = parse_pe_u16(next(arg)?, "--major-os-version")?;
            }
            "--minor-os-version" => {
                pe_os_version.1 = parse_pe_u16(next(arg)?, "--minor-os-version")?;
            }
            "--major-image-version" => {
                pe_image_version.0 = parse_pe_u16(next(arg)?, "--major-image-version")?;
            }
            "--minor-image-version" => {
                pe_image_version.1 = parse_pe_u16(next(arg)?, "--minor-image-version")?;
            }
            "--major-subsystem-version" => {
                pe_subsystem_version.0 =
                    parse_pe_u16(next(arg)?, "--major-subsystem-version")?;
            }
            "--minor-subsystem-version" => {
                pe_subsystem_version.1 =
                    parse_pe_u16(next(arg)?, "--minor-subsystem-version")?;
            }
            s if s.starts_with("--major-os-version=") => {
                pe_os_version.0 =
                    parse_pe_u16(&s["--major-os-version=".len()..], "--major-os-version")?;
            }
            s if s.starts_with("--minor-os-version=") => {
                pe_os_version.1 =
                    parse_pe_u16(&s["--minor-os-version=".len()..], "--minor-os-version")?;
            }
            s if s.starts_with("--major-image-version=") => {
                pe_image_version.0 = parse_pe_u16(
                    &s["--major-image-version=".len()..],
                    "--major-image-version",
                )?;
            }
            s if s.starts_with("--minor-image-version=") => {
                pe_image_version.1 = parse_pe_u16(
                    &s["--minor-image-version=".len()..],
                    "--minor-image-version",
                )?;
            }
            s if s.starts_with("--major-subsystem-version=") => {
                pe_subsystem_version.0 = parse_pe_u16(
                    &s["--major-subsystem-version=".len()..],
                    "--major-subsystem-version",
                )?;
            }
            s if s.starts_with("--minor-subsystem-version=") => {
                pe_subsystem_version.1 = parse_pe_u16(
                    &s["--minor-subsystem-version=".len()..],
                    "--minor-subsystem-version",
                )?;
            }
            "--pdb" => pdb = Some(PathBuf::from(next("--pdb")?)),
            s if s.starts_with("--pdb=") => {
                let path = &s["--pdb=".len()..];
                if path.is_empty() {
                    bail!("--pdb: missing output path");
                }
                pdb = Some(PathBuf::from(path));
            }
            "--out-implib" => out_implib = Some(PathBuf::from(next("--out-implib")?)),
            s if s.starts_with("--out-implib=") => {
                let path = &s["--out-implib=".len()..];
                if path.is_empty() {
                    bail!("--out-implib: missing output path");
                }
                out_implib = Some(PathBuf::from(path));
            }
            "--output-def" => output_def = Some(PathBuf::from(next("--output-def")?)),
            s if s.starts_with("--output-def=") => {
                let path = &s["--output-def=".len()..];
                if path.is_empty() {
                    bail!("--output-def: missing output path");
                }
                output_def = Some(PathBuf::from(path));
            }
            "--export-all-symbols" => export_all_symbols = true,
            "--exclude-all-symbols" => export_all_symbols = false,
            "--export" => {
                let value = next("--export")?;
                if value.is_empty() {
                    bail!("--export: missing export specification");
                }
                pe_exports.push(value.to_string());
            }
            s if s.starts_with("--export=") => {
                let value = &s["--export=".len()..];
                if value.is_empty() {
                    bail!("--export: missing export specification");
                }
                pe_exports.push(value.to_string());
            }
            "--large-address-aware" => pe_large_address_aware = true,
            "--disable-large-address-aware" => pe_large_address_aware = false,
            //
            // Remaining MinGW compatibility behaviors: automatic imports,
            // pseudo-relocations, export renaming/filtering, and other niche
            // output controls. Each would change the file bald writes, so
            // each is refused by name rather than ignored.
            "--add-stdcall-alias" | "--base_file" | "--compat-implib"
            | "--disable-auto-image-base" | "--disable-auto-import"
            | "--disable-long-section-names"
            | "--disable-reloc-section" | "--disable-runtime-pseudo-reloc"
            | "--disable-stdcall-fixup" | "--dll-search-prefix"
            | "--enable-auto-image-base" | "--enable-auto-import"
            | "--enable-extra-pe-debug" | "--enable-extra-pep-debug"
            | "--enable-long-section-names" | "--enable-reloc-section"
            | "--enable-runtime-pseudo-reloc" | "--enable-stdcall-fixup"
            | "--exclude-modules-for-implib" | "--exclude-symbols"
            | "--force-exe-suffix" | "--kill-at"
            | "--thumb-entry"
            | "--warn-duplicate-exports" => bail!(
                "{arg} is not implemented by bald's PE/COFF backend"
            ),
            // ---- gold's spellings.
            //
            // Real requests bald can carry out with what it has.
            "--no-pic-executable" => pie = false,
            "--thread-count" => {
                threads = Some(parse_u64(next(arg)?).map_err(|e| {
                    anyhow::anyhow!("--thread-count: {e}")
                })? as usize);
            }
            s if s.starts_with("--thread-count=") => {
                threads = Some(parse_u64(&s["--thread-count=".len()..]).map_err(|e| {
                    anyhow::anyhow!("--thread-count: {e}")
                })? as usize);
            }
            "--spare-dynamic-tags" => {
                spare_dynamic_tags = parse_u64(next(arg)?)
                    .map_err(|e| anyhow::anyhow!("--spare-dynamic-tags: {e}"))?;
            }
            // Advisory, or a description of what bald does anyway: gold's
            // per-phase thread counts (bald sizes one pool), its build-id
            // tree-hash tuning (bald hashes the image in parallel and gets a
            // content hash either way), its archive pre-read (bald reads
            // every archive's symbols in parallel already), its file-mapping
            // and preallocation switches (bald mmaps and preallocates), its
            // ICF iteration count (bald iterates to a fixpoint), its sysv
            // hash tuning, and diagnostics bald does not emit.
            "--thread-count-initial" | "--thread-count-middle" | "--thread-count-final"
            | "--build-id-chunk-size-for-treehash"
            | "--build-id-min-file-size-for-treehash"
            | "--hash-bucket-empty-fraction"
            | "--icf-iterations"
            | "--rosegment-gap"
            | "--stub-group-size" => {
                next(arg)?;
            }
            s if s.starts_with("--thread-count-initial=")
                || s.starts_with("--thread-count-middle=")
                || s.starts_with("--thread-count-final=")
                || s.starts_with("--build-id-chunk-size-for-treehash=")
                || s.starts_with("--build-id-min-file-size-for-treehash=")
                || s.starts_with("--hash-bucket-empty-fraction=")
                || s.starts_with("--icf-iterations=")
                || s.starts_with("--rosegment-gap=")
                || s.starts_with("--stub-group-size=") => {}
            "--keep-files-mapped" | "--no-keep-files-mapped" | "--posix-fallocate"
            | "--no-posix-fallocate" | "--preread-archive-symbols" | "--strip-lto-sections"
            | "--no-detect-odr-violations" | "--no-cref" | "--warn-search-mismatch"
            | "--no-warn-constructors" | "--no-warn-shared-textrel" | "--warn-shared-textrel"
            | "--no-warn-drop-version" | "--warn-drop-version" | "--no-enum-size-warning"
            | "--no-wchar-size-warning" | "--debug" | "-p" | "-no-pipeline-knowledge"
            | "--ctors-in-init-array" | "--disable-linker-version" | "--enable-linker-version" => {}
            s if s.starts_with("--debug=") || s.starts_with("-fuse-ld") => {}
            // gold's incremental linking is a different design from bald's
            // (which relinks and patches in place), and its options name
            // states bald has no way to honour.
            s if s.starts_with("--incremental-") => bail!(
                "{s} is not implemented: bald's --incremental reserves growth room and \
                 patches an unchanged output in place, with no separate incremental state \
                 to update"
            ),
            "--no-ctors-in-init-array" => bail!(
                "--no-ctors-in-init-array is not implemented: bald folds legacy .ctors \
                 into .init_array, which is what the positive form asks for"
            ),
            "--section-ordering-file" | "--weak-unresolved-symbols" | "--strip-debug-gdb"
            | "--strip-debug-non-line" | "--emit-stub-syms" | "--no-emit-stub-syms" => bail!(
                "{arg} is not implemented: a linker script's SECTIONS orders output \
                 sections, --unresolved-symbols decides what an unresolved reference \
                 does, and bald's --strip-debug is all-or-nothing"
            ),
            s if s.starts_with("--section-ordering-file=") => bail!(
                "{s} is not implemented: a linker script's SECTIONS command orders \
                 output sections"
            ),
            // Architectures bald does not target, again.
            "--fix-arm1176" | "--no-fix-arm1176" | "--fix-v4bx" | "--fix-v4bx-interworking"
            | "--no-fix-cortex-a53-835769" | "--no-fix-cortex-a53-843419" | "--no-fix-cortex-a8"
            | "--long-plt" | "--no-long-plt" => bail!(
                "{arg} is not implemented: it is an ARM option, and bald targets \
                 x86-64, aarch64 and riscv64"
            ),
            "--plt-align" | "--plt-localentry" | "--no-plt-localentry" | "--plt-static-chain"
            | "--no-plt-static-chain" | "--plt-thread-safe" | "--no-plt-thread-safe"
            | "--secure-plt" | "--stub-group-multi" | "--no-stub-group-multi" | "--toc-sort"
            | "--no-toc-sort" | "--tls-optimize" | "--no-tls-optimize"
            | "--tls-get-addr-optimize" | "--no-tls-get-addr-optimize" | "--text-reorder"
            | "--no-text-reorder" => bail!(
                "{arg} is not implemented: it is a PowerPC option, and bald targets \
                 x86-64, aarch64 and riscv64"
            ),
            s if s.starts_with("--plt-align=") => bail!(
                "{s} is not implemented: it is a PowerPC option, and bald targets \
                 x86-64, aarch64 and riscv64"
            ),
            // --add-needed is --copy-dt-needed-entries under gold's name, and
            // gets the same warning rather than silence.
            "--add-needed" => warn(format_args!(
                "--add-needed is not implemented: a reference must name its own library"
            )),
            // ---- options that describe what bald already does
            //
            // `--fortran-common`: an archive member defining a common symbol
            // is extracted to upgrade it, which is bald's extraction rule.
            // `--ignore-function-address-equality`: permission for an
            // optimization bald does not perform. `--no-optimize-bb-jumps`,
            // `--no-relax-gp`: optimizations bald does not perform either.
            // `--mmap-output-file`: bald always writes through a mapping.
            // `--fat-lto-objects`: a fat object's IR is what bald's plugin
            // claims. `--no-dependent-libraries`: bald does not add
            // libraries an object asks for (see the warning below).
            "--fortran-common"
            | "--ignore-function-address-equality"
            | "--no-optimize-bb-jumps"
            | "--mmap-output-file"
            | "--fat-lto-objects"
            | "--no-warn-ifunc-textrel"
            | "--warn-ifunc-textrel" => {}
            s if s.starts_with("--warn-backrefs-exclude") || s.starts_with("--rsp-quoting=posix") => {}
            // ---- refused by name, with the reason
            "--optimize-bb-jumps" => bail!(
                "--optimize-bb-jumps is not implemented: it rewrites jumps between \
                 basic-block sections, which changes the instructions in the output"
            ),
            "--no-mmap-output-file" => bail!(
                "--no-mmap-output-file is not implemented: bald writes every output \
                 through a mapping, and the copy path it asks for does not exist"
            ),
            "--no-fortran-common" => bail!(
                "--no-fortran-common is not implemented: bald extracts an archive \
                 member that upgrades a common symbol, which is what the positive \
                 form asks for"
            ),
            "--no-fat-lto-objects" => bail!(
                "--no-fat-lto-objects is not implemented: bald's plugin claims a fat \
                 object's IR, and linking its machine code instead would be a \
                 different program"
            ),

            "--vs-diagnostics" => bail!(
                "--vs-diagnostics is not implemented: bald has one diagnostic format"
            ),
            "--split-stack-adjust-size" => {
                bail!("--split-stack-adjust-size is not implemented: bald does not \
                       implement split stacks")
            }
            s if s.starts_with("--rsp-quoting") => bail!(
                "{s} is not implemented: bald reads response files with POSIX quoting"
            ),
            s if s.starts_with("--mllvm")
                || s.starts_with("--lto-")
                || s.starts_with("--opt-remarks-")
                || s.starts_with("--load-pass-plugin") =>
            {
                bail!(
                    "{s} is not implemented: bald drives LTO through the linker \
                     plugin, so LLVM's own options go to it with -plugin-opt="
                )
            }
            // Architectures bald does not target. Saying which is more use
            // than saying no.
            "--be8" | "--fix-cortex-a8" | "--merge-exidx-entries"
            | "--no-merge-exidx-entries" | "--target1-abs" | "--target1-rel"
            | "--pic-veneer" | "--cmse-implib" | "--in-implib"
            | "--fix-cortex-a53-835769" => bail!(
                "{arg} is not implemented: it is an ARM 32-bit option, and bald \
                 targets x86-64, aarch64 and riscv64"
            ),
            s if s.starts_with("--target2") => bail!(
                "{s} is not implemented: it is an ARM 32-bit option, and bald \
                 targets x86-64, aarch64 and riscv64"
            ),
            "--power10-stubs" | "--no-power10-stubs" | "--toc-optimize"
            | "--no-toc-optimize" | "--pcrel-optimize" | "--no-pcrel-optimize" => bail!(
                "{arg} is not implemented: it is a PowerPC option, and bald targets \
                 x86-64, aarch64 and riscv64"
            ),
            s if s.starts_with("--power10-stubs=") => bail!(
                "{s} is not implemented: it is a PowerPC option, and bald targets \
                 x86-64, aarch64 and riscv64"
            ),
            // Call-graph ordering: hot callers and callees onto the same
            // pages. lld's default is on, and a link whose objects carry no
            // profile never notices.
            "--call-graph-profile-sort" => call_graph_profile_sort = true,
            "--no-call-graph-profile-sort" => call_graph_profile_sort = false,
            s if s.starts_with("--call-graph-profile-sort=") => {
                // lld names its clustering algorithms here. bald has one,
                // C^3, which is what `hfsort` selects there.
                match &s["--call-graph-profile-sort=".len()..] {
                    "none" => call_graph_profile_sort = false,
                    "hfsort" | "c3" => call_graph_profile_sort = true,
                    other => bail!(
                        "--call-graph-profile-sort={other} is not implemented: \
                         bald sorts with C^3 (`hfsort`) or not at all (`none`)"
                    ),
                }
            }
            s if s.starts_with("--call-graph-ordering-file=") || s == "--call-graph-ordering-file" => {
                let path = match s.strip_prefix("--call-graph-ordering-file=") {
                    Some(p) => p.to_string(),
                    None => next(arg)?.to_string(),
                };
                note_aux_file(&path);
                let text = std::fs::read_to_string(&path)
                    .map_err(|e| anyhow::anyhow!("cannot read {path}: {e}"))?;
                aux_hash = aux_hash.rotate_left(5) ^ fnv1a(text.as_bytes());
                for (n, line) in text.lines().enumerate() {
                    let line = line.trim();
                    if line.is_empty() || line.starts_with('#') {
                        continue;
                    }
                    let mut parts = line.split_whitespace();
                    match (parts.next(), parts.next(), parts.next()) {
                        (Some(from), Some(to), Some(count)) => {
                            let weight = count.parse::<u64>().map_err(|e| {
                                anyhow::anyhow!("{path}:{}: bad count {count:?}: {e}", n + 1)
                            })?;
                            call_graph_order.push((from.to_string(), to.to_string(), weight));
                        }
                        _ => bail!("{path}:{}: expected `<caller> <callee> <count>`", n + 1),
                    }
                }
            }
            "--print-symbol-order" => print_symbol_order = Some(PathBuf::from(next(arg)?.to_string())),
            s if s.starts_with("--print-symbol-order=") => {
                print_symbol_order = Some(PathBuf::from(&s["--print-symbol-order=".len()..]))
            }
            s if s.starts_with("--remap-inputs=") => {
                remap_inputs.push(parse_remap_rule(&s["--remap-inputs=".len()..])?)
            }
            "--remap-inputs" => remap_inputs.push(parse_remap_rule(next(arg)?)?),
            // One rule per line, blank lines and `#` comments skipped: the
            // form a build system generates.
            s if s.starts_with("--remap-inputs-file=") => read_remap_file(
                &s["--remap-inputs-file=".len()..],
                &mut remap_inputs,
                &mut aux_hash,
            )?,
            s if s.starts_with("--split-by-file=") || s.starts_with("--split-by-reloc=") => {
                bail!(
                    "{s} is not implemented: it splits an output section once it \
                     exceeds a size or relocation count, for targets whose relocation \
                     tables cannot address more, and none of bald's can"
                )
            }
            // --copy-dt-needed-entries asks for references to resolve
            // against libraries only named by DT_NEEDED. bald resolves
            // against the link line, so saying nothing would be a lie about
            // which symbols can be found.
            "--copy-dt-needed-entries" => warn(format_args!(
                "--copy-dt-needed-entries is not implemented: a reference must name its own library"
            )),
            s if s.starts_with("--hash-size=") => {}
            // --oformat binary writes the image instead of an ELF around it;
            // every other format name is the ELF bald already writes, and a
            // name for another target is an error rather than a surprise.
            "--oformat" => oformat_binary = check_oformat(next("--oformat")?)?,
            s if s.starts_with("--oformat=") => {
                oformat_binary = check_oformat(&s["--oformat=".len()..])?
            }
            "--print-memory-usage" => print_memory_usage = true,
            "-y" | "--trace-symbol" => trace_symbols.push(next(arg)?.to_string()),
            s if s.starts_with("--trace-symbol=") => {
                trace_symbols.push(s["--trace-symbol=".len()..].to_string())
            }
            s if s.starts_with("-y") && s.len() > 2 => trace_symbols.push(s[2..].to_string()),
            "--cref" => cref = true,
            "--emit-relocs" | "-q" => emit_relocs = true,
            "--check-sections" => check_sections = true,
            "--no-check-sections" => check_sections = false,
            "--gc-sections" => gc_sections = true,
            "--icf=all" => icf = IcfArg::All,
            "--icf=safe" => icf = IcfArg::Safe,
            "--icf=none" | "--no-icf" => icf = IcfArg::None,
            "--icf" => {
                let m = next(arg)?;
                icf = match m {
                    "all" => IcfArg::All,
                    "safe" => IcfArg::Safe,
                    "none" => IcfArg::None,
                    other => bail!("unknown --icf mode: {other}"),
                }
            }
            "--no-gc-sections" => gc_sections = false,
            s if s.starts_with("--build-id=") => {
                build_id = parse_build_id(&s["--build-id=".len()..])?
            }
            s if s.starts_with("-plugin-opt=") => {
                plugin_opts.push(s["-plugin-opt=".len()..].to_string());
            }
            s if s.starts_with("--hash-style=") || s.starts_with("-hash-style=") => {
                hash_style = parse_hash_style(s.rsplit_once('=').unwrap().1)?;
            }
            s if s.starts_with("--sysroot=") => {
                sysroot = Some(PathBuf::from(&s["--sysroot=".len()..]))
            }
            s if s.starts_with("-dynamic-linker=") => {}
            s if s.starts_with("-o") && s.len() > 2 => output = PathBuf::from(&s[2..]),
            s if s.starts_with("-e") && s.len() > 2 && !s.starts_with("--") => {
                entry = s[2..].to_string();
            }
            s if s.starts_with("--entry=") => entry = s["--entry=".len()..].to_string(),
            s if s.starts_with("--version-script=") => {
                load_version_script(
                    &s["--version-script=".len()..],
                    &mut version_text,
                    &mut aux_hash,
                )?
            }
            s if s.starts_with("--dynamic-list=") => {
                load_dynamic_list(&s["--dynamic-list=".len()..], &mut dynamic_list, &mut aux_hash)?;
                dynamic_list_symbolic = true;
                dynamic_list_explicit = true;
            }
            s if s.starts_with("--export-dynamic-symbol-list=") => {
                load_dynamic_list(
                    &s["--export-dynamic-symbol-list=".len()..],
                    &mut dynamic_list,
                    &mut aux_hash,
                )?;
                dynamic_list_explicit = true;
            }
            s if s.starts_with("--export-dynamic-symbol=") => {
                dynamic_list
                    .get_or_insert_with(Default::default)
                    .add_str(&s["--export-dynamic-symbol=".len()..]);
                dynamic_list_explicit = true;
            }
            s if s.starts_with("--wrap=") => wrap.push(s["--wrap=".len()..].to_string()),
            s if s.starts_with("--undefined=") => {
                undefined.push(s["--undefined=".len()..].to_string())
            }
            s if s.starts_with("--require-defined=") => {
                undefined.push(s["--require-defined=".len()..].to_string())
            }
            s if s.starts_with("--exclude-libs=") => {
                exclude_libs.extend(
                    s["--exclude-libs=".len()..].split([',', ':']).map(str::to_string),
                );
            }
            s if s.starts_with("-Map=") => map_file = Some(PathBuf::from(&s["-Map=".len()..])),
            s if s.starts_with("-init=") => init = Some(s["-init=".len()..].to_string()),
            s if s.starts_with("-fini=") => fini = Some(s["-fini=".len()..].to_string()),
            s if s.starts_with("--defsym=") => match parse_defsym(&s["--defsym=".len()..])? {
                (n, DefsymRhs::Abs(v)) => defsyms.push((n, v)),
                (n, DefsymRhs::Alias(a)) => defsym_aliases.push((n, a)),
            },
            // Linker -O level and debug-section compression don't affect output
            // correctness for bald; accept and ignore.
            s if s.len() == 3 && s.starts_with("-O") && s.as_bytes()[2].is_ascii_digit() => {}
            // --compress-debug-sections[=zlib|zstd|none|zlib-gnu]. bald
            // implements the zlib and zstd SHF_COMPRESSED formats; a bare flag
            // means zlib (GNU ld's default). The deprecated .zdebug_ zlib-gnu
            // (and anything unrecognized) falls back to no compression —
            // opt-in and correctness-preserving to leave debug sections raw.
            "--compress-debug-sections" => compress_debug = DebugCompress::Zlib,
            s if s.starts_with("--compress-debug-sections=") => {
                compress_debug = match &s["--compress-debug-sections=".len()..] {
                    "zlib" => DebugCompress::Zlib,
                    "zstd" => DebugCompress::Zstd,
                    _ => DebugCompress::None,
                };
            }
            s if s.starts_with("--sort-section") => {}
            s if s.starts_with("-rpath=") => rpath.push(s["-rpath=".len()..].to_string()),
            s if s.starts_with("--rpath=") => rpath.push(s["--rpath=".len()..].to_string()),
            s if s.starts_with("-rpath-link=") || s.starts_with("--rpath-link=") => {}
            s if s.starts_with("-soname=") => soname = Some(s["-soname=".len()..].to_string()),
            // -Ttext-segment=<addr> / -Ttext-segment <addr>: set the load
            // address of the first (text) segment for a non-PIE image.
            "-Ttext-segment" => {
                image_base = Some(parse_u64(next("-Ttext-segment")?).map_err(|_| {
                    anyhow::anyhow!("invalid address for -Ttext-segment")
                })?)
            }
            s if s.starts_with("-Ttext-segment=") => {
                image_base = Some(parse_u64(&s["-Ttext-segment=".len()..]).map_err(|_| {
                    anyhow::anyhow!("invalid address for -Ttext-segment")
                })?)
            }
            // -T <script> / --script <script>: a linker script. Everything
            // it says that bald can honor is applied; anything it cannot is
            // an error naming the construct, never a silent partial apply.
            // -dT/--default-script differs only in precedence against the
            // built-in script, and bald has no built-in script to lose to.
            "-T" | "--script" | "-dT" | "--default-script" => {
                let path = next(arg)?;
                apply_linker_script(
                    path,
                    LinkerScriptState {
                        sections: &mut script_sections,
                        entry: &mut script_entry,
                        lib_dirs: &mut lib_dirs,
                        aux_hash: &mut aux_hash,
                        format: &mut script_format,
                        output: &mut output_from_script,
                        startup: &mut startup_file,
                        externs: &mut undefined,
                        force_common: &mut force_common,
                        inhibit_common: &mut inhibit_common,
                        version_text: &mut version_text,
                        no_cross_refs: &mut no_cross_refs,
                        inputs: &mut inputs,
                    },
                    ScriptInputMode {
                        as_needed,
                        whole_archive,
                        link_static,
                    },
                )?;
            }
            s if s.starts_with("--script=")
                || s.starts_with("--default-script=")
                || (s.starts_with("-T") && s.len() > 2) =>
            {
                let path = match s.split_once('=') {
                    Some((_, p)) => p,
                    None => &s["-T".len()..],
                };
                apply_linker_script(
                    path,
                    LinkerScriptState {
                        sections: &mut script_sections,
                        entry: &mut script_entry,
                        lib_dirs: &mut lib_dirs,
                        aux_hash: &mut aux_hash,
                        format: &mut script_format,
                        output: &mut output_from_script,
                        startup: &mut startup_file,
                        externs: &mut undefined,
                        force_common: &mut force_common,
                        inhibit_common: &mut inhibit_common,
                        version_text: &mut version_text,
                        no_cross_refs: &mut no_cross_refs,
                        inputs: &mut inputs,
                    },
                    ScriptInputMode {
                        as_needed,
                        whole_archive,
                        link_static,
                    },
                )?;
            }
            // --subsystem <name>[:major[.minor]]> selects the Windows PE
            // subsystem and can set its optional-header version in one form.
            "--subsystem" => {
                let (name, version) = parse_pe_subsystem(next("--subsystem")?)?;
                subsystem = Some(name);
                if let Some(version) = version {
                    pe_subsystem_version = version;
                }
            }
            s if s.starts_with("--subsystem=") => {
                let (name, version) = parse_pe_subsystem(&s["--subsystem=".len()..])?;
                subsystem = Some(name);
                if let Some(version) = version {
                    pe_subsystem_version = version;
                }
            }
            s if s.starts_with("--soname=") => soname = Some(s["--soname=".len()..].to_string()),
            s if s.starts_with("-h") && s.len() > 2 => soname = Some(s[2..].to_string()),
            s if s.starts_with("-F") => framework_dirs.push(PathBuf::from(&s[2..])),
            s if s.starts_with("-L") => lib_dirs.push(PathBuf::from(&s[2..])),
            s if s.starts_with("-l") => inputs.push(Input {
                kind: InputKind::Lib(s[2..].to_string()),
                direct: false,
                as_needed,
                weak: false,
                whole_archive,
                link_static,
                binary: binary_format,
                lazy: lazy_objects,
            }),
            // POSIX end of options: everything after it is a file, whatever
            // it looks like.
            "--" => {
                for rest in argv.by_ref() {
                    inputs.push(Input {
                        kind: InputKind::File(rest),
                        direct: true,
                        as_needed,
                        weak: false,
                        whole_archive,
                        link_static,
                        binary: binary_format,
                lazy: lazy_objects,
                    });
                }
            }
            s if s.starts_with('-') => bail!("unknown flag: {s}"),
            _ => inputs.push(Input {
                kind: InputKind::File(arg),
                direct: true,
                as_needed,
                weak: false,
                whole_archive,
                link_static,
                binary: binary_format,
                lazy: lazy_objects,
            }),
        }
    }

    // STARTUP(file) in a script is an input, and the first one of all.
    if let Some(file) = startup_file {
        inputs.insert(
            0,
            Input {
                kind: InputKind::File(String::leak(file)),
                direct: false,
                as_needed: false,
                weak: false,
                whole_archive: false,
                link_static: false,
                binary: false,
                lazy: false,
            },
        );
    }
    // OUTPUT("name") in a script says where to write when `-o` did not.
    if output == *"a.out"
        && let Some(o) = output_from_script
    {
        output = PathBuf::from(o);
    }
    // --orphan-handling: it is the SECTIONS command that decides what an
    // orphan is, so the mode lives with the script. Without one bald has no
    // orphans — its built-in layout names everything it creates — and a
    // link that asked for the check deserves to hear that rather than have
    // the flag quietly do nothing.
    match (orphan_handling, script_sections.as_mut()) {
        (OrphanHandling::Place, _) => {}
        (mode, Some(sc)) if sc.insert().is_none() => {
            if mode == OrphanHandling::Discard {
                std::sync::Arc::get_mut(sc)
                    .expect("the script is not shared yet")
                    .set_discard_orphans();
            }
        }
        _ => warn(format_args!(
            "--orphan-handling has nothing to act on without a SECTIONS script"
        )),
    }
    // ENTRY() in a script names the entry symbol, but an explicit -e on the
    // command line outranks it (GNU ld's precedence).
    if !entry_explicit && let Some(e) = script_entry {
        entry = e;
    }
    // --default-symver: every exported symbol that no version script named
    // gets one whose name is the soname. That is a version script — the
    // catch-all node ld's own implementation amounts to — so it is written
    // as one and parsed with the rest, which keeps one set of matching rules
    // in the link (an explicit name still outranks this wildcard).
    if default_symver {
        match &soname {
            Some(name) => version_text.push(format!("{name} {{ global: *; }};")),
            // ld takes the version name from the soname; with no soname
            // there is no name to give, and silently versioning nothing
            // would be the wrong kind of quiet.
            None => bail!("--default-symver needs a -soname to take the version name from"),
        }
    }
    // Every version script the link was given, as one: the grammar is a
    // list of version nodes, so they concatenate.
    if !version_text.is_empty() {
        version_script = Some(
            bald_version_script::VersionScript::parse(&version_text.join("\n"))
                .map_err(|e| anyhow::anyhow!("version script: {e}"))?,
        );
    }
    // Last: a script's STARTUP() or INPUT() may be the only inputs there are.
    if inputs.is_empty() {
        bail!("no input files");
    }
    // ld: "--no-define-common may not be used without -shared". It is a
    // statement about who allocates the storage at run time, and in an
    // executable there is nobody else.
    if inhibit_common && !shared {
        bail!("--no-define-common may not be used without -shared");
    }
    let aux_files = take_aux_files();
    // Both of these write beside the output when given no path of their own.
    let separate_debug_file = separate_debug_on.then(|| {
        separate_debug_file.unwrap_or_else(|| {
            let mut p = output.clone().into_os_string();
            p.push(".dbg");
            PathBuf::from(p)
        })
    });
    // GNU's sysroot marker is interpreted after parsing so --sysroot is
    // global rather than accidentally positional. This also covers
    // SEARCH_DIR entries collected from linker scripts.
    for dir in &mut lib_dirs {
        *dir = expand_sysroot_path(dir, sysroot.as_deref());
    }

    // --time-trace with no path writes beside the output, as lld does.
    let time_trace = time_trace_on.then(|| {
        time_trace.unwrap_or_else(|| {
            let mut p = output.clone().into_os_string();
            p.push(".time-trace");
            PathBuf::from(p)
        })
    });
    Ok(Args {
        inputs,
        lib_dirs,
        framework_dirs,
        output,
        entry,
        // A section header table is the only way to reach `.symtab` and the
        // rest; without one they are bytes nothing can name, so ld drops
        // them and so does this.
        strip_all: strip_all || z.no_section_headers,
        strip_debug,
        stats,
        fork,
        threads,
        gc_sections,
        icf,
        static_mode,
        dynamic_linker,
        pie,
        execstack: z.execstack,
        build_id,
        package_metadata,
        retain_symbols,
        undef_action,
        fatal_warnings,
        no_section_headers: z.no_section_headers,
        allow_shlib_undefined,
        just_symbols,
        z_flags: z.flags,
        print_gc_sections,
        orphan_handling,
        dependency_file,
        time_trace,
        time_trace_granularity,
        print_archive_stats,
        why_extract,
        print_symbol_counts,
        reproduce,
        gdb_index,
        separate_debug_file,
        aux_files,
        magic,
        unique,
        section_order,
        compress_rules,
        symbol_order,
        warn_symbol_ordering,
        print_icf_sections,
        keep_unique,
        spare_program_headers,
        rosegment,
        verbose,
        gc_keep_exported,
        ignore_unresolved,
        warn_execstack,
        error_execstack,
        warn_rwx_segments,
        error_rwx_segments,
        no_warnings,
        audit,
        depaudit,
        filter,
        auxiliary,
        relro: z.relro,
        eh_frame_hdr,
        now: z.now,
        pack_relative_relocs: z.pack_relative_relocs,
        hash_style,
        compress_debug,
        shared,
        soname,
        arch,
        dead_strip,
        undefined_dynamic,
        flat_namespace,
        compatibility_version,
        current_version,
        dependency_info,
        sectcreate,
        sectalign,
        segprot,
        aliases,
        lto_library,
        unexported_symbols,
        order_file,
        headerpad,
        headerpad_max,
        bundle,
        objc_load,
        discard_locals,
        rpath,
        no_fixup_chains,
        ignore_optimization_hints,
        exported_symbols,
        syslibroot,
        sysroot,
        platform_version,
        export_dynamic,
        version_script,
        dynamic_list,
        dynamic_list_symbolic,
        // -Bsymbolic-functions is symbolic binding that keeps data dynamic;
        // an explicit list takes that rule's place entirely.
        dynamic_data: dynamic_data
            || (matches!(
                bsymbolic,
                Bsymbolic::Functions | Bsymbolic::NonWeakFunctions
            ) && !dynamic_list_explicit),
        no_undefined_version,
        aux_hash,
        wrap,
        allow_multiple_def: z.allow_multiple_def,
        defsyms,
        defsym_aliases,
        bsymbolic,
        undefined,
        exclude_libs,
        no_undefined: z.no_undefined,
        spare_dynamic_tags,
        section_start,
        unresolved,
        init,
        fini,
        incremental,
        map_file,
        print_map,
        trace,
        why_load,
        max_page_size: z.max_page_size,
        image_base,
        script_sections,
        script_format,
        force_common,
        unique_orphans,
        relax,
        relax_gp,
        remap_inputs,
        why_live,
        dependent_libraries,
        gnu_unique,
        android_relr_tags,
        memtag_mode,
        memtag_heap,
        memtag_stack,
        execute_only,
        undefined_glob,
        error_limit,
        save_temps,
        call_graph_profile_sort,
        call_graph_order,
        print_symbol_order,
        no_define_common: inhibit_common,
        no_cross_refs,
        oformat_binary,
        print_memory_usage,
        check_sections,
        trace_symbols,
        cref,
        emit_relocs,
        subsystem,
        pe_stack_reserve,
        pe_stack_commit,
        pe_heap_reserve,
        pe_heap_commit,
        pe_os_version,
        pe_image_version,
        pe_subsystem_version,
        pe_file_alignment,
        pe_section_alignment,
        pdb,
        out_implib,
        output_def,
        export_all_symbols,
        pe_exports,
        pe_definitions,
        pe_large_address_aware,
        no_default_libraries,
        relocatable,
        plugin,
        plugin_opts,
    })
}

/// One -z keyword (spaced or glued form).
/// The `-z` requests that are not simple booleans: bits for the loader and
/// the stack size, gathered so `handle_z` keeps one parameter instead of
/// three more.
#[derive(Default)]
pub struct ZFlags {
    /// DT_FLAGS_1 bits asked for by name (`-z nodelete`, `-z interpose`, ...).
    pub dt_flags_1: u64,
    /// DT_FLAGS bits that come with them (`-z origin` sets DF_ORIGIN too).
    pub dt_flags: u64,
    /// `-z stack-size=N`: PT_GNU_STACK's p_memsz, the stack the loader
    /// should give this program.
    pub stack_size: Option<u64>,
}

struct ZOptions {
    execstack: Option<bool>,
    relro: bool,
    now: bool,
    pack_relative_relocs: bool,
    no_undefined: bool,
    allow_multiple_def: bool,
    max_page_size: Option<u64>,
    no_section_headers: bool,
    flags: ZFlags,
}

impl Default for ZOptions {
    fn default() -> Self {
        Self {
            execstack: None,
            relro: true,
            now: false,
            pack_relative_relocs: false,
            no_undefined: false,
            allow_multiple_def: false,
            max_page_size: None,
            no_section_headers: false,
            flags: ZFlags::default(),
        }
    }
}

fn handle_z(kw: &str, z: &mut ZOptions) -> Result<()> {
    match kw {
        "execstack" => z.execstack = Some(true),
        "noexecstack" => z.execstack = Some(false),
        "relro" => z.relro = true,
        "norelro" => z.relro = false,
        "now" => z.now = true,
        "pack-relative-relocs" => z.pack_relative_relocs = true,
        "lazy" => z.now = false,
        "defs" => z.no_undefined = true,
        "undefs" => z.no_undefined = false,
        "muldefs" => z.allow_multiple_def = true,
        "nosectionheader" => z.no_section_headers = true,
        "sectionheader" => z.no_section_headers = false,
        s if s.starts_with("max-page-size=") => {
            let v = parse_u64(&s["max-page-size=".len()..])
                .map_err(|_| anyhow::anyhow!("-z {s}: bad value"))?;
            // Must divide the non-PIE base address (0x400000) so p_vaddr and
            // p_offset stay congruent modulo the page size.
            if !v.is_power_of_two() || !(0x1000..=0x40_0000).contains(&v) {
                bail!("-z max-page-size={v:#x}: must be a power of two between 4KiB and 4MiB");
            }
            z.max_page_size = Some(v);
        }
        // Bits the loader reads, and nothing for the linker to decide: the
        // link line is asking for a promise about this object's lifetime,
        // binding or search behaviour, and the tag carries it.
        "global" => z.flags.dt_flags_1 |= DF_1_GLOBAL,
        "initfirst" => z.flags.dt_flags_1 |= DF_1_INITFIRST,
        "interpose" => z.flags.dt_flags_1 |= DF_1_INTERPOSE,
        "loadfltr" => z.flags.dt_flags_1 |= DF_1_LOADFLTR,
        "nodefaultlib" => z.flags.dt_flags_1 |= DF_1_NODEFLIB,
        "nodelete" => z.flags.dt_flags_1 |= DF_1_NODELETE,
        "nodlopen" => z.flags.dt_flags_1 |= DF_1_NOOPEN,
        "nodump" => z.flags.dt_flags_1 |= DF_1_NODUMP,
        // ld sets the old flag as well: a loader that predates DT_FLAGS_1
        // still has to know it must expand $ORIGIN.
        "origin" => {
            z.flags.dt_flags_1 |= DF_1_ORIGIN;
            z.flags.dt_flags |= DF_ORIGIN;
        }
        s if s.starts_with("stack-size=") => {
            z.flags.stack_size = Some(
                parse_u64(&s["stack-size=".len()..])
                    .map_err(|_| anyhow::anyhow!("-z {s}: bad value"))?,
            );
        }
        // Known, and nothing to do about them here: bald already lays code
        // out in its own segment, refuses the relocations `-z text` is about,
        // sizes pages from max-page-size alone, and takes the CET properties
        // from the objects that carry them.
        "separate-code"
        | "noseparate-code"
        | "text"
        | "notext"
        | "textoff"
        | "ibt"
        | "shstk"
        | "execute-only"
        | "rodynamic"
        | "keep-text-section-prefix"
        | "nokeep-text-section-prefix"
        | "start-stop-gc"
        | "nostart-stop-gc"
        | "dynamic-undefined-weak"
        | "nodynamic-undefined-weak"
        | "norelro-nonalloc" => {}
        s if s.starts_with("common-page-size=") || s.starts_with("cet-report=") => {}
        // Anything else is a request nobody is acting on. ld says so rather
        // than swallowing it, and a typo in a build script deserves the same.
        other => warn(format_args!("-z {other} ignored")),
    }
    Ok(())
}

/// Parse a segment protection: some of `r`, `w`, `x`, or `-`/`none`.
fn parse_prot(v: &str) -> Result<i32> {
    if v == "-" || v.eq_ignore_ascii_case("none") {
        return Ok(0);
    }
    let mut p = 0;
    for c in v.chars() {
        p |= match c {
            'r' | 'R' => 1, // VM_PROT_READ
            'w' | 'W' => 2, // VM_PROT_WRITE
            'x' | 'X' => 4, // VM_PROT_EXECUTE
            other => bail!("-segprot: {other:?} is not one of r, w, x"),
        };
    }
    Ok(p)
}

fn parse_macho_platform(platform: &str) -> Result<u32> {
    Ok(match platform.to_ascii_lowercase().as_str() {
        "macos" => 1,
        "ios" => 2,
        "tvos" => 3,
        "watchos" => 4,
        "bridgeos" => 5,
        "maccatalyst" | "mac-catalyst" | "ios-macabi" => 6,
        "iossimulator" | "ios-simulator" => 7,
        "tvossimulator" | "tvos-simulator" => 8,
        "watchossimulator" | "watchos-simulator" => 9,
        "driverkit" => 10,
        "xros" | "visionos" => 11,
        "xrsimulator" | "xros-simulator" | "visionos-simulator" => 12,
        other => bail!("unknown Mach-O platform {other:?}"),
    })
}

fn expand_sysroot_path(path: &Path, sysroot: Option<&Path>) -> PathBuf {
    let text = path.to_string_lossy();
    let tail = text
        .strip_prefix('=')
        .or_else(|| text.strip_prefix("$SYSROOT"))
        .or_else(|| text.strip_prefix("${SYSROOT}"));
    let Some(tail) = tail else {
        return path.to_path_buf();
    };
    match sysroot {
        Some(root) => root.join(tail.trim_start_matches('/')),
        // With no configured sysroot, GNU ld's marker denotes the host root.
        None => PathBuf::from(format!("/{}", tail.trim_start_matches('/'))),
    }
}

/// Parse a Mach-O dylib/version (`x[.y[.z]]`) into its packed form.
///
/// The encoding is 16 bits of major and 8 each of minor and patch, so the
/// ranges are not the same and a value that overflows its field would silently
/// corrupt the next one — `1.0.256` must be rejected, not wrapped.
fn parse_dylib_version(v: &str) -> Result<u32> {
    let mut parts = v.split('.');
    let mut field = |max: u32, what: &str| -> Result<u32> {
        match parts.next() {
            None | Some("") => Ok(0),
            Some(t) => {
                let n: u32 = t.parse().map_err(|_| {
                    anyhow::anyhow!("bad dylib version \"{v}\": {what} is not a number")
                })?;
                if n > max {
                    bail!("bad dylib version \"{v}\": {what} must be 0..={max}");
                }
                Ok(n)
            }
        }
    };
    let major = field(0xffff, "major")?;
    let minor = field(0xff, "minor")?;
    let patch = field(0xff, "patch")?;
    if parts.next().is_some() {
        bail!("bad dylib version \"{v}\": expected at most x.y.z");
    }
    Ok((major << 16) | (minor << 8) | patch)
}

/// Accept a linker emulation name for one of bald's supported targets.
fn check_emulation(emu: &str) -> Result<()> {
    match emu {
        "elf_x86_64" | "i386pep" | "aarch64linux" | "aarch64elf" | "elf64lriscv" | "elf_i386" => {
            Ok(())
        }
        other => bail!("unsupported emulation {other} (x86-64/PE64, aarch64, riscv64, i386)"),
    }
}

/// `--remap-inputs=<glob>=<file>`. The pattern may itself contain `=` only
/// before the last one, which is the separator ld and lld both use.
fn parse_remap_rule(rule: &str) -> Result<(String, String)> {
    match rule.rsplit_once('=') {
        Some((from, to)) if !from.is_empty() => Ok((from.to_string(), to.to_string())),
        _ => bail!("--remap-inputs needs <glob>=<file>, not {rule:?}"),
    }
}

/// `--remap-inputs-file`: one `<glob>=<file>` rule per line, `#` comments
/// and blank lines skipped.
fn read_remap_file(
    path: &str,
    rules: &mut Vec<(String, String)>,
    aux_hash: &mut u64,
) -> Result<()> {
    note_aux_file(path);
    let text =
        std::fs::read_to_string(path).map_err(|e| anyhow::anyhow!("cannot read {path}: {e}"))?;
    *aux_hash = aux_hash.rotate_left(7) ^ fnv1a(text.as_bytes());
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if !line.is_empty() {
            rules.push(parse_remap_rule(line)?);
        }
    }
    Ok(())
}

fn parse_hash_style(style: &str) -> Result<HashStyle> {
    Ok(match style {
        "sysv" => HashStyle::Sysv,
        "gnu" => HashStyle::Gnu,
        "both" => HashStyle::Both,
        _ => bail!("unknown hash style: {style}"),
    })
}

fn parse_unresolved(mode: &str) -> Result<Unresolved> {
    Ok(match mode {
        "ignore-all" => Unresolved::IgnoreAll,
        "report-all" => Unresolved::ReportAll,
        "ignore-in-object-files" => Unresolved::IgnoreInObjectFiles,
        "ignore-in-shared-libs" => Unresolved::IgnoreInSharedLibs,
        other => bail!("unknown --unresolved-symbols mode: {other}"),
    })
}

fn parse_section_start(spec: &str) -> Result<(String, u64)> {
    let Some((name, addr)) = spec.split_once('=') else {
        bail!("--section-start expects NAME=ADDRESS, got `{spec}`");
    };
    Ok((name.to_string(), parse_address(addr)?))
}

fn parse_memtag_mode(mode: &str) -> Result<MemtagMode> {
    Ok(match mode {
        "none" => MemtagMode::None,
        "sync" => MemtagMode::Sync,
        "async" => MemtagMode::Async,
        other => bail!("--android-memtag-mode: expected none, sync or async, got {other}"),
    })
}

fn parse_u64(val: &str) -> Result<u64, std::num::ParseIntError> {
    if let Some(hex) = val.strip_prefix("0x").or_else(|| val.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16)
    } else {
        val.parse::<u64>()
    }
}

fn parse_pe_size_pair(text: &str, option: &str) -> Result<(u64, Option<u64>)> {
    let mut fields = text.split(',');
    let reserve_text = fields.next().unwrap_or_default();
    if reserve_text.is_empty() {
        bail!("{option}: missing reserve size");
    }
    let reserve = parse_address(reserve_text)
        .map_err(|_| anyhow::anyhow!("{option}: invalid reserve size `{reserve_text}`"))?;
    let commit = match fields.next() {
        Some("") => bail!("{option}: missing commit size after comma"),
        Some(value) => Some(
            parse_address(value)
                .map_err(|_| anyhow::anyhow!("{option}: invalid commit size `{value}`"))?,
        ),
        None => None,
    };
    if fields.next().is_some() {
        bail!("{option}: expected reserve[,commit]");
    }
    if commit.is_some_and(|commit| commit > reserve) {
        bail!("{option}: commit size exceeds reserve size");
    }
    Ok((reserve, commit))
}

fn parse_pe_u16(text: &str, option: &str) -> Result<u16> {
    let value = parse_address(text)
        .map_err(|_| anyhow::anyhow!("{option}: invalid version component `{text}`"))?;
    u16::try_from(value).map_err(|_| anyhow::anyhow!("{option}: value {value} exceeds 65535"))
}

fn parse_pe_alignment(text: &str, option: &str) -> Result<u32> {
    let value =
        parse_address(text).map_err(|_| anyhow::anyhow!("{option}: invalid alignment `{text}`"))?;
    let value = u32::try_from(value)
        .map_err(|_| anyhow::anyhow!("{option}: alignment {value} exceeds 32 bits"))?;
    if value == 0 || !value.is_power_of_two() {
        bail!("{option}: alignment must be a nonzero power of two");
    }
    Ok(value)
}

fn parse_pe_subsystem(text: &str) -> Result<(String, Option<(u16, u16)>)> {
    let Some((name, version)) = text.split_once(':') else {
        return Ok((text.to_string(), None));
    };
    if name.is_empty() || version.is_empty() {
        bail!("--subsystem: expected name[:major[.minor]]");
    }
    let (major, minor) = version.split_once('.').unwrap_or((version, "0"));
    if minor.contains('.') {
        bail!("--subsystem: expected name[:major[.minor]]");
    }
    Ok((
        name.to_string(),
        Some((
            parse_pe_u16(major, "--subsystem")?,
            parse_pe_u16(minor, "--subsystem")?,
        )),
    ))
}

/// Parse `--defsym name=value`. We support an absolute integer value (the
/// common form, e.g. `sym=0x1000` or `sym=42`); symbol-alias forms are not
/// supported and reported rather than silently mishandled.
/// The right-hand side of a `--defsym name=<rhs>`: either an absolute integer
/// or the name of another symbol to alias.
enum DefsymRhs {
    Abs(u64),
    Alias(String),
}

fn parse_defsym(s: &str) -> Result<(String, DefsymRhs)> {
    let (name, val) = s
        .split_once('=')
        .ok_or_else(|| anyhow::anyhow!("--defsym expects name=value, got `{s}`"))?;
    let val = val.trim();
    let rhs = match parse_u64(val) {
        Ok(n) => DefsymRhs::Abs(n),
        // A bare identifier is a symbol alias (name=other). Arithmetic
        // expressions (name=other+4, etc.) are not supported and are rejected
        // rather than silently mishandled.
        Err(_) => {
            let ident = !val.is_empty()
                && val
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'$'));
            if !ident {
                anyhow::bail!(
                    "--defsym {name}={val}: only an integer or a symbol name is supported"
                );
            }
            DefsymRhs::Alias(val.to_string())
        }
    };
    Ok((name.trim().to_string(), rhs))
}

/// Parser outputs a linker script can update in place.
struct LinkerScriptState<'a> {
    sections: &'a mut Option<std::sync::Arc<bald_script::Sections>>,
    entry: &'a mut Option<String>,
    lib_dirs: &'a mut Vec<PathBuf>,
    aux_hash: &'a mut u64,
    format: &'a mut Option<String>,
    output: &'a mut Option<String>,
    startup: &'a mut Option<String>,
    externs: &'a mut Vec<String>,
    force_common: &'a mut bool,
    inhibit_common: &'a mut bool,
    version_text: &'a mut Vec<String>,
    no_cross_refs: &'a mut Vec<(bool, Vec<Vec<u8>>)>,
    inputs: &'a mut Vec<Input>,
}

/// Positional input flags in effect where the script appeared.
#[derive(Clone, Copy)]
struct ScriptInputMode {
    as_needed: bool,
    whole_archive: bool,
    link_static: bool,
}

/// Read a `-T` linker script and apply all of it: the SECTIONS command and
/// ENTRY/SEARCH_DIR here, its INPUT/GROUP entries into the input list at the
/// position the option appeared.
fn apply_linker_script(
    path: &'static str,
    mut state: LinkerScriptState<'_>,
    mode: ScriptInputMode,
) -> Result<()> {
    match load_linker_script(path, &mut state)? {
        ScriptInputs::None => {}
        // A file list and nothing else: hand the script itself to the input
        // expansion, which resolves the entries the way GNU ld does (script
        // directory, then the search path) and keeps AS_NEEDED scoped.
        ScriptInputs::WholeScript => state.inputs.push(Input {
            kind: InputKind::File(path),
            direct: false,
            as_needed: mode.as_needed,
            weak: false,
            whole_archive: mode.whole_archive,
            link_static: mode.link_static,
            binary: false,
            lazy: false,
        }),
        ScriptInputs::Entries(entries) => {
            push_script_inputs(
                entries,
                path,
                state.inputs,
                mode.whole_archive,
                mode.link_static,
            )
        }
    }
    Ok(())
}

/// What a `-T` script asks of the input list.
enum ScriptInputs {
    /// Nothing: no INPUT/GROUP entries.
    None,
    /// A file list and nothing else.
    WholeScript,
    /// A file list alongside a SECTIONS command. The script cannot be an
    /// input of its own then — reading it as one would reject it for the
    /// SECTIONS it carries — so its entries join the list directly.
    Entries(Vec<bald_script::ScriptInput>),
}

/// Read and parse a `-T` linker script, applying everything in it that is
/// not an input: the SECTIONS command, ENTRY, SEARCH_DIR.
fn load_linker_script(path: &str, state: &mut LinkerScriptState<'_>) -> Result<ScriptInputs> {
    note_aux_file(path);
    let text = std::fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("cannot read linker script {path}: {e}"))?;
    // Like a version script: the null-link fast path must re-link when the
    // script's CONTENT changes, not only when its name does.
    *state.aux_hash = state.aux_hash.rotate_left(9) ^ fnv1a(text.as_bytes());
    // `INCLUDE "file"` resolves against the including script's directory,
    // then the -L search path, as GNU ld resolves it. Included content is
    // folded into the aux hash too, so editing one re-links.
    let dir = Path::new(path)
        .parent()
        .unwrap_or(Path::new("."))
        .to_path_buf();
    let dirs = state.lib_dirs.clone();
    let included = std::cell::RefCell::new(Vec::<u64>::new());
    let load = |name: &str| -> std::result::Result<String, String> {
        let direct = dir.join(name);
        let found = if direct.exists() {
            direct
        } else {
            dirs.iter()
                .map(|d| d.join(name))
                .find(|p| p.exists())
                .unwrap_or_else(|| PathBuf::from(name))
        };
        note_aux_file(&found);
        let text = std::fs::read_to_string(&found)
            .map_err(|e| format!("cannot read INCLUDEd script {}: {e}", found.display()))?;
        included.borrow_mut().push(fnv1a(text.as_bytes()));
        Ok(text)
    };
    let script = bald_script::Script::parse_with(&text, Some(&load))
        .map_err(|e| anyhow::anyhow!("{path}: {e}"))?;
    for h in included.into_inner() {
        *state.aux_hash = state.aux_hash.rotate_left(9) ^ h;
    }
    let has_sections = script.sections.is_some();
    if let Some(new) = script.sections {
        if state.sections.is_some() {
            bail!("{path}: a second linker script with a SECTIONS command");
        }
        *state.sections = Some(std::sync::Arc::new(new));
    }
    if let Some(e) = script.entry {
        state.entry.get_or_insert(e);
    }
    for dir in script.search_dirs {
        state.lib_dirs.push(PathBuf::from(dir));
    }
    if let Some(f) = script.output_format {
        state.format.get_or_insert(f);
    }
    if let Some(o) = script.output {
        state.output.get_or_insert(o);
    }
    state.externs.extend(script.externs);
    *state.force_common |= script.force_common;
    *state.inhibit_common |= script.inhibit_common;
    for group in script.no_cross_refs {
        state.no_cross_refs.push((
            group.to_only,
            group.sections.into_iter().map(|s| s.into_bytes()).collect(),
        ));
    }
    for text in script.version {
        // Same grammar as --version-script, and it merges with one.
        bald_version_script::VersionScript::parse(&text)
            .map_err(|e| anyhow::anyhow!("{path}: VERSION: {e}"))?;
        state.version_text.push(text);
    }
    if let Some(file) = script.startup {
        state.startup.get_or_insert(file);
    }
    Ok(match (has_sections, script.inputs.is_empty()) {
        (_, true) => ScriptInputs::None,
        (false, false) => ScriptInputs::WholeScript,
        (true, false) => ScriptInputs::Entries(script.inputs),
    })
}

/// Turn a script's INPUT/GROUP entries into inputs. A `-lfoo` entry searches
/// like any other -l; a relative name resolves against the script's own
/// directory first, as GNU ld resolves it.
fn push_script_inputs(
    entries: Vec<bald_script::ScriptInput>,
    script_path: &str,
    inputs: &mut Vec<Input>,
    whole_archive: bool,
    link_static: bool,
) {
    let dir = Path::new(script_path).parent().unwrap_or(Path::new("."));
    for e in entries {
        let kind = match e.path.strip_prefix("-l") {
            Some(lib) => InputKind::Lib(lib.to_string()),
            None => {
                let local = dir.join(&e.path);
                let path = if local.exists() {
                    local.to_string_lossy().into_owned()
                } else {
                    e.path
                };
                InputKind::File(String::leak(path))
            }
        };
        inputs.push(Input {
            kind,
            direct: false,
            as_needed: e.as_needed,
            weak: false,
            whole_archive,
            link_static,
            binary: false,
            lazy: false,
        });
    }
}

/// Read a version script and add it to the link's version text. Several of
/// them accumulate — `--version-script` twice, or once beside a `VERSION`
/// command in a linker script — because the grammar is a list of version
/// nodes and ld merges them the same way.
fn load_version_script(path: &str, text_out: &mut Vec<String>, aux_hash: &mut u64) -> Result<()> {
    note_aux_file(path);
    let text = std::fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("cannot read version script {path}: {e}"))?;
    // Fold the script's CONTENT into the aux hash: the null-link fast path
    // must re-link when the script changes even if the command line didn't.
    *aux_hash = aux_hash.rotate_left(9) ^ fnv1a(text.as_bytes());
    // Parsed here only to report the error against the file it came from;
    // the accumulated text is parsed as one script below.
    bald_version_script::VersionScript::parse(&text).map_err(|e| anyhow::anyhow!("{path}: {e}"))?;
    text_out.push(text);
    Ok(())
}

fn load_dynamic_list(
    path: &str,
    list: &mut Option<bald_version_script::DynamicList>,
    aux_hash: &mut u64,
) -> Result<()> {
    note_aux_file(path);
    let text = std::fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("cannot read dynamic list {path}: {e}"))?;
    // Same reasoning as a version script: the null-link fast path has to
    // re-link when the file's content changes, not only its name.
    *aux_hash = aux_hash.rotate_left(9) ^ fnv1a(text.as_bytes());
    let patterns = bald_version_script::DynamicList::parse_file(&text)
        .map_err(|e| anyhow::anyhow!("{path}: {e}"))?;
    let list = list.get_or_insert_with(Default::default);
    for pattern in patterns {
        list.add(pattern);
    }
    Ok(())
}

/// `--oformat NAME`: is it the raw-image format? Anything else has to be an
/// ELF the link could actually produce.
fn check_oformat(name: &str) -> Result<bool> {
    if name == "binary" {
        return Ok(true);
    }
    if name.starts_with("elf64") || name.starts_with("elf32") || name == "default" {
        return Ok(false);
    }
    bail!("--oformat {name} is not a format bald writes (try `binary` or an elf64-* name)")
}

/// A linker-script style address: hexadecimal with an 0x prefix, or decimal.
fn parse_address(text: &str) -> Result<u64> {
    let trimmed = text.trim();
    let parsed = match trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => trimmed.parse::<u64>(),
    };
    parsed.map_err(|_| anyhow::anyhow!("cannot parse address `{text}`"))
}

/// Plain FNV-1a, for aux-input content folded into the args hash.
fn fnv1a(bytes: &[u8]) -> u64 {
    let mut h = 0xCBF2_9CE4_8422_2325u64;
    for &b in bytes {
        h = (h ^ b as u64).wrapping_mul(0x0000_0100_0000_01B3);
    }
    h
}

fn print_help() {
    println!(
        "bald — a fast ELF linker

USAGE: bald [OPTIONS] <objects/archives>...

OPTIONS:
    -o <file>       Output path (default: a.out)
    -e <symbol>     Entry point symbol (default: _start)
    -L <dir>        Add a library search directory
    -l <name>       Link lib<name>.a from the search path (-l:file for exact)
    -s              Omit the symbol table and debug info
    -S              Omit debug info, keep the symbol table
    -E, --export-dynamic  Export defined globals from the executable's dynsym
    -rpath <dir>    Add a DT_RUNPATH loader search path (repeatable)
    -u <symbol>     Enter an undefined reference (forces archive extraction)
    -Bsymbolic[-functions]  Bind a shared library's own references directly
    -init/-fini <sym>  Symbol for DT_INIT/DT_FINI (default: section address)
    -Map <file>, -M Write/print a link map
    --whole-archive Force-include every member of following archives
    -Bstatic/-Bdynamic  Search following -l for .a-only / .so (positional)
    --exclude-libs <libs|ALL>  Do not export symbols from these archives
    --version-script <file>  Filter/version exported symbols (global/local)
    -T, --script <file>  Linker script: SECTIONS lays the image out
    --section-start=<name>=<addr>, -Ttext/-Tdata/-Tbss=<addr>  Place one section
    --wrap <sym>    Redirect refs: sym→__wrap_sym, __real_sym→sym
    --defsym <s=v>  Define symbol s (absolute integer, or an alias of another symbol)
    --allow-multiple-definition  Keep the first of duplicated symbols
    --no-undefined, -z defs  Error on undefined symbols in -shared links
    -z max-page-size=<n>  Loadable-segment alignment
    -Ttext-segment=<addr>  Load address of the first segment (non-PIE)
    --stack/--heap reserve[,commit]  Set PE memory reservations
    --file-alignment/--section-alignment <n>  Set PE layout alignment
    --pdb <file>    Write a PE CodeView record and matching source-level PDB
    --out-implib <file>  Write a PE import library for DLL exports
    --output-def <file>  Write a module-definition file for DLL exports
    --export <spec>      Export a PE symbol (also accepts /EXPORT:<spec>)
    /DEF:<file>          Read exports from a PE module-definition file
    --no-fork       Do not fork (fork hides teardown latency from the caller)
    --stats         Print per-phase timing to stderr
    -v, --version   Print version"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    // Parse from string slices, as if the program name were already skipped.
    // `parse` takes `&'static str` args (production leaks argv), so tests
    // leak their inputs too.
    fn p(args: &[&str]) -> Result<Args> {
        parse(args.iter().map(|s| &*String::leak(s.to_string())))
    }

    fn paths(a: &Args) -> Vec<String> {
        a.inputs
            .iter()
            .map(|i| match &i.kind {
                InputKind::File(p) => format!("F:{p}"),
                InputKind::Lib(l) => format!("L:{l}"),
                InputKind::Framework(f) => format!("W:{f}"),
            })
            .collect()
    }

    #[test]
    fn no_inputs_is_an_error() {
        assert!(p(&["-o", "out"]).is_err());
    }

    #[test]
    fn output_forms() {
        assert_eq!(
            p(&["-o", "x", "a.o"]).unwrap().output.display().to_string(),
            "x"
        );
        assert_eq!(
            p(&["--output", "x", "a.o"])
                .unwrap()
                .output
                .display()
                .to_string(),
            "x"
        );
        assert_eq!(
            p(&["-ox", "a.o"]).unwrap().output.display().to_string(),
            "x"
        ); // glued
    }

    #[test]
    fn entry_forms() {
        assert_eq!(p(&["-e", "start", "a.o"]).unwrap().entry, "start");
        assert_eq!(p(&["-estart", "a.o"]).unwrap().entry, "start"); // glued
        assert_eq!(p(&["--entry=start", "a.o"]).unwrap().entry, "start");
        assert_eq!(p(&["a.o"]).unwrap().entry, "_start"); // default
    }

    #[test]
    fn lib_and_libpath_forms() {
        let a = p(&["-L", "/x", "-L/y", "-l", "foo", "-lbar", "a.o"]).unwrap();
        assert_eq!(
            a.lib_dirs
                .iter()
                .map(|d| d.display().to_string())
                .collect::<Vec<_>>(),
            vec!["/x", "/y"]
        );
        assert_eq!(paths(&a), vec!["L:foo", "L:bar", "F:a.o"]); // order preserved
    }

    #[test]
    fn output_kind_flags() {
        assert!(p(&["-shared", "a.o"]).unwrap().shared);
        assert!(p(&["--dll", "a.o"]).unwrap().shared);
        assert!(p(&["-pie", "a.o"]).unwrap().pie);
        assert!(!p(&["-pie", "-no-pie", "a.o"]).unwrap().pie); // last wins
        assert!(p(&["-static", "a.o"]).unwrap().static_mode);
        assert!(p(&["-s", "a.o"]).unwrap().strip_all);
        assert!(p(&["--strip-all", "a.o"]).unwrap().strip_all);
        assert!(p(&["-S", "a.o"]).unwrap().strip_debug);
        assert!(!p(&["-S", "a.o"]).unwrap().strip_all); // -S keeps the symtab
        assert!(p(&["a.o"]).unwrap().fork); // fork on by default
        assert!(!p(&["--no-fork", "a.o"]).unwrap().fork);
        assert!(p(&["--gc-sections", "a.o"]).unwrap().gc_sections);
        assert!(
            p(&["-ignore_optimization_hints", "a.o"])
                .unwrap()
                .ignore_optimization_hints
        );
    }

    #[test]
    fn thread_count_flags() {
        // Default: no request, the pool policy decides.
        assert_eq!(p(&["a.o"]).unwrap().threads, None);
        assert_eq!(p(&["--threads=8", "a.o"]).unwrap().threads, Some(8));
        assert_eq!(p(&["--no-threads", "a.o"]).unwrap().threads, Some(1));
        // Bare --threads is mold's "decide for me", not an error.
        assert_eq!(p(&["--threads", "a.o"]).unwrap().threads, None);
        // A build system passing these must never fail the link outright,
        // but a nonsense count is worth rejecting loudly.
        assert!(p(&["--threads=0", "a.o"]).is_err());
        assert!(p(&["--threads=x", "a.o"]).is_err());
    }

    #[test]
    fn z_keywords_spaced_and_glued() {
        assert!(p(&["-z", "now", "a.o"]).unwrap().now);
        assert!(p(&["-znow", "a.o"]).unwrap().now); // glued form
        assert_eq!(
            p(&["-z", "noexecstack", "a.o"]).unwrap().execstack,
            Some(false)
        );
        assert_eq!(p(&["-zexecstack", "a.o"]).unwrap().execstack, Some(true));
        assert!(!p(&["-z", "norelro", "a.o"]).unwrap().relro);
        assert!(p(&["a.o"]).unwrap().relro); // relro on by default
        let a = p(&[
            "-Bgroup",
            "-z",
            "defs",
            "-zmuldefs",
            "-zpack-relative-relocs",
            "-z",
            "nosectionheader",
            "-z",
            "max-page-size=8192",
            "-z",
            "stack-size=16384",
            "-zorigin",
            "a.o",
        ])
        .unwrap();
        assert!(a.no_undefined);
        assert!(a.allow_multiple_def);
        assert!(a.pack_relative_relocs);
        assert!(a.no_section_headers);
        assert!(a.strip_all);
        assert_eq!(a.max_page_size, Some(8192));
        assert_eq!(a.z_flags.stack_size, Some(16384));
        assert_ne!(a.z_flags.dt_flags_1 & bald_elf::DF_1_GROUP, 0);
        assert_ne!(a.z_flags.dt_flags_1 & DF_1_ORIGIN, 0);
        assert_ne!(a.z_flags.dt_flags & DF_ORIGIN, 0);
        // Unknown -z keyword is accepted and ignored, not an error.
        assert!(p(&["-z", "somethingelse", "a.o"]).is_ok());
    }

    #[test]
    fn as_needed_is_positional() {
        // Only inputs *after* --as-needed carry the flag; --no-as-needed resets.
        let a = p(&["a.o", "--as-needed", "-lb", "--no-as-needed", "-lc"]).unwrap();
        assert_eq!(a.inputs.len(), 3);
        assert!(!a.inputs[0].as_needed); // a.o (before)
        assert!(a.inputs[1].as_needed); //  -lb (in region)
        assert!(!a.inputs[2].as_needed); // -lc (after reset)
    }

    #[test]
    fn whole_archive_is_positional() {
        let a = p(&["--whole-archive", "x.a", "--no-whole-archive", "y.a"]).unwrap();
        assert!(a.inputs[0].whole_archive); // x.a bracketed
        assert!(!a.inputs[1].whole_archive); // y.a after --no-whole-archive
    }

    #[test]
    fn bstatic_bdynamic_is_positional() {
        // How rustc brackets its static rlibs while leaving system libs dynamic.
        let a = p(&["-Bstatic", "-lfoo", "-Bdynamic", "-lc", "-ldl"]).unwrap();
        assert!(a.inputs[0].link_static); // -lfoo inside -Bstatic
        assert!(!a.inputs[1].link_static); // -lc after -Bdynamic
        assert!(!a.inputs[2].link_static); // -ldl still dynamic
        // -Bstatic is positional, NOT the global -static: a .so must still link.
        assert!(!a.static_mode);
        // -dn/-dy are the classic aliases.
        let b = p(&["-dn", "-lx", "-dy", "-ly"]).unwrap();
        assert!(b.inputs[0].link_static);
        assert!(!b.inputs[1].link_static);
        // -static remains the global mode and marks every -l static.
        let c = p(&["-static", "-lz"]).unwrap();
        assert!(c.static_mode);
    }

    #[test]
    fn defsym_parsing() {
        assert_eq!(
            p(&["--defsym=a=0x10", "o.o"]).unwrap().defsyms,
            vec![("a".into(), 0x10)]
        );
        assert_eq!(
            p(&["--defsym", "b=42", "o.o"]).unwrap().defsyms,
            vec![("b".into(), 42)]
        );
        assert!(p(&["--defsym=bad", "o.o"]).is_err()); // no '='
        // A bare identifier RHS is a symbol alias, not an error.
        assert_eq!(
            p(&["--defsym=x=other_sym", "o.o"]).unwrap().defsym_aliases,
            vec![("x".into(), "other_sym".into())]
        );
        // Arithmetic expressions are still unsupported.
        assert!(p(&["--defsym=x=other+4", "o.o"]).is_err());
    }

    #[test]
    fn rpath_accumulates() {
        assert_eq!(
            p(&["-rpath", "/a", "-rpath=/b", "-R", "/c", "o.o"])
                .unwrap()
                .rpath,
            vec!["/a", "/b", "/c"]
        );
    }

    #[test]
    fn wrap_and_export_and_muldefs() {
        assert_eq!(
            p(&["--wrap=malloc", "--wrap", "free", "o.o"]).unwrap().wrap,
            vec!["malloc", "free"]
        );
        assert!(p(&["-E", "o.o"]).unwrap().export_dynamic);
        assert!(p(&["--export-dynamic", "o.o"]).unwrap().export_dynamic);
        assert!(
            p(&["--allow-multiple-definition", "o.o"])
                .unwrap()
                .allow_multiple_def
        );
    }

    #[test]
    fn soname_forms() {
        assert_eq!(
            p(&["-soname", "libx.so", "o.o"]).unwrap().soname.as_deref(),
            Some("libx.so")
        );
        assert_eq!(
            p(&["-h", "libx.so", "o.o"]).unwrap().soname.as_deref(),
            Some("libx.so")
        );
        assert_eq!(
            p(&["-hlibx.so", "o.o"]).unwrap().soname.as_deref(),
            Some("libx.so")
        ); // glued
        assert_eq!(
            p(&["-soname=libx.so", "o.o"]).unwrap().soname.as_deref(),
            Some("libx.so")
        );
        // The glued `-h<soname>` rule must NOT swallow -hash-style=<style>
        // (the GCC driver passes the single-dash form): a shared library's
        // DT_SONAME would otherwise be corrupted to "ash-style=gnu".
        let gnu = p(&["-hash-style=gnu", "o.o"]).unwrap();
        assert_eq!(gnu.soname, None);
        assert_eq!(gnu.hash_style, HashStyle::Gnu);
        assert_eq!(
            p(&["--hash-style=sysv", "o.o"]).unwrap().hash_style,
            HashStyle::Sysv
        );
        assert_eq!(
            p(&["--hash-style=both", "o.o"]).unwrap().hash_style,
            HashStyle::Both
        );
        assert!(p(&["--hash-style=unknown", "o.o"]).is_err());
    }

    #[test]
    fn emulation_and_unknown_flags() {
        assert!(p(&["-m", "elf_x86_64", "o.o"]).is_ok());
        assert!(p(&["-m", "i386pep", "o.o"]).is_ok());
        // The 32-bit target is real now; what it does not do (dynamic
        // linking) is refused later, where the link knows it is dynamic.
        assert!(p(&["-m", "elf_i386", "o.o"]).is_ok());
        assert!(p(&["-m", "elf32_x86_64", "o.o"]).is_err()); // x32, which bald has not
        assert!(p(&["--totally-unknown-flag", "o.o"]).is_err());
        // Cross-target emulations the GCC driver passes, in the joined `-m<emu>`
        // spelling it uses — aarch64 and riscv64 must be accepted, not just x86.
        assert!(p(&["-maarch64linux", "o.o"]).is_ok());
        assert!(p(&["-melf64lriscv", "o.o"]).is_ok());
        assert!(p(&["-mfoobar", "o.o"]).is_err()); // still rejects unknown targets
        assert!(p(&["-b", "elf32-i386", "o.o"]).is_ok());
        let bundle = p(&["-bundle", "o.o"]).unwrap();
        assert!(bundle.shared && bundle.bundle);
        // Accepted no-ops don't error, including -X/-x (discard locals/all).
        assert!(
            p(&[
                "-O2",
                "--nxcompat",
                "--warn-common",
                "--sort-common",
                "-znoexecstack",
                "o.o"
            ])
            .is_ok()
        );
        assert!(p(&["-X", "-x", "--discard-locals", "--discard-all", "o.o"]).is_ok());
    }

    #[test]
    fn version_script_missing_file_errors() {
        assert!(p(&["--version-script=/no/such/file", "o.o"]).is_err());
    }

    #[test]
    fn subsystem_forms() {
        assert_eq!(
            p(&["--subsystem", "windows", "o.o"])
                .unwrap()
                .subsystem
                .as_deref(),
            Some("windows")
        );
        assert_eq!(
            p(&["--subsystem=console", "o.o"])
                .unwrap()
                .subsystem
                .as_deref(),
            Some("console")
        );
        assert_eq!(p(&["o.o"]).unwrap().subsystem, None);
    }

    #[test]
    fn pe_optional_header_controls() {
        let a = p(&[
            "--stack=0x300000,0x8000",
            "--heap",
            "0x400000,0x9000",
            "--file-alignment=1024",
            "--section-alignment",
            "8192",
            "--major-os-version=10",
            "--minor-os-version",
            "2",
            "--major-image-version",
            "3",
            "--minor-image-version=4",
            "--subsystem=windows:7.5",
            "o.o",
        ])
        .unwrap();
        assert_eq!((a.pe_stack_reserve, a.pe_stack_commit), (0x300000, 0x8000));
        assert_eq!((a.pe_heap_reserve, a.pe_heap_commit), (0x400000, 0x9000));
        assert_eq!((a.pe_file_alignment, a.pe_section_alignment), (1024, 8192));
        assert_eq!(a.pe_os_version, (10, 2));
        assert_eq!(a.pe_image_version, (3, 4));
        assert_eq!(a.pe_subsystem_version, (7, 5));
        assert_eq!(a.subsystem.as_deref(), Some("windows"));
        assert!(p(&["--stack=4096,8192", "o.o"]).is_err());
        assert!(p(&["--file-alignment=768", "o.o"]).is_err());
        assert_eq!(
            p(&["--pdb=app.pdb", "o.o"]).unwrap().pdb.as_deref(),
            Some(std::path::Path::new("app.pdb"))
        );
        let pe = p(&[
            "--out-implib=app.lib",
            "--output-def",
            "app.def",
            "--export-all-symbols",
            "--disable-large-address-aware",
            "o.o",
        ])
        .unwrap();
        assert_eq!(
            pe.out_implib.as_deref(),
            Some(std::path::Path::new("app.lib"))
        );
        assert_eq!(
            pe.output_def.as_deref(),
            Some(std::path::Path::new("app.def"))
        );
        assert!(pe.export_all_symbols);
        assert!(!pe.pe_large_address_aware);
    }

    #[test]
    fn pe_explicit_exports_preserve_absolute_input_paths() {
        let args = p(&[
            "/ExPoRt:public=internal,@7,DATA",
            "--export",
            "forwarded=KERNEL32.GetCurrentProcessId",
            "--export=plain",
            "/DeF:/tmp/exports.txt",
            "/tmp/input.obj",
        ])
        .unwrap();
        assert_eq!(
            args.pe_exports,
            [
                "public=internal,@7,DATA",
                "forwarded=KERNEL32.GetCurrentProcessId",
                "plain",
            ]
        );
        assert_eq!(
            paths(&args),
            ["F:/tmp/exports.txt", "F:/tmp/input.obj"]
        );
        assert_eq!(args.pe_definitions, [PathBuf::from("/tmp/exports.txt")]);
        assert!(p(&["/EXPORT:", "o.obj"]).is_err());
        assert!(p(&["/DEF:", "o.obj"]).is_err());
        assert!(p(&["--export=", "o.obj"]).is_err());
    }

    #[test]
    fn platform_version_is_parsed_and_validated() {
        assert_eq!(
            p(&[
                "-platform_version",
                "ios-simulator",
                "17.2",
                "18.1.3",
                "o.o"
            ])
            .unwrap()
            .platform_version,
            (7, (17 << 16) | (2 << 8), (18 << 16) | (1 << 8) | 3)
        );
        assert!(p(&["-platform_version", "plan9", "1", "1", "o.o"]).is_err());
        assert!(p(&["-platform_version", "macos", "14.256", "15", "o.o"]).is_err());
    }

    #[test]
    fn sysroot_expands_marked_library_paths_independent_of_option_order() {
        let args = p(&[
            "-L=/usr/lib",
            "-L$SYSROOT/lib64",
            "-L${SYSROOT}/opt/lib",
            "-L/not/sysrooted",
            "--sysroot=/sdk",
            "o.o",
        ])
        .unwrap();
        assert_eq!(
            args.lib_dirs,
            vec![
                PathBuf::from("/sdk/usr/lib"),
                PathBuf::from("/sdk/lib64"),
                PathBuf::from("/sdk/opt/lib"),
                PathBuf::from("/not/sysrooted"),
            ]
        );
        assert_eq!(args.sysroot, Some(PathBuf::from("/sdk")));
        assert_eq!(
            p(&["-L=/host/lib", "o.o"]).unwrap().lib_dirs,
            vec![PathBuf::from("/host/lib")]
        );
    }
}
