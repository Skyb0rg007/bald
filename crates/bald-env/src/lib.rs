//! The one place the linker reads its environment: [`Var`] lists every
//! variable, and typed helpers parse the ones with shared meaning.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

pub mod isolated;

macro_rules! vars {
    ($($(#[doc = $doc:literal])+ $variant:ident = $name:literal,)+) => {
        /// An environment variable the linker reads. Reads go through
        /// [`get`] and friends; `scripts/check-env-reads.py` keeps other
        /// production code from calling `std::env` directly.
        #[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
        pub enum Var {
            $($(#[doc = $doc])+ $variant,)+
        }

        impl Var {
            pub const ALL: &[Var] = &[$(Var::$variant),+];

            pub const fn name(self) -> &'static str {
                match self {
                    $(Var::$variant => $name,)+
                }
            }
        }
    };
}

vars! {
    // Bald's user-facing settings (listed in the README).
    /// Relink cache: unset (or on), off, or a path; see [`cache`].
    Cache = "BALD_CACHE",
    /// The LLVM LTO helper, like `--lto-adapter=PATH`.
    LtoAdapter = "BALD_LTO_ADAPTER",
    /// Windows: off disables large pages; see [`large_pages_disabled`].
    LargePages = "BALD_LARGE_PAGES",
    /// Worker-pool size when `--threads` is absent.
    Threads = "BALD_THREADS",
    /// `0` or `1`: `--no-incremental` or `--incremental` for links whose
    /// command line says neither.
    Incremental = "BALD_INCREMENTAL",

    // Diagnostics and test controls. Every Bald variable outside the README
    // is named `BALD_INTERNAL_*`, and may change or go in any release.
    /// Resource limit on merged CTF: bytes.
    InternalCtfMaxBytes = "BALD_INTERNAL_CTF_MAX_BYTES",
    /// Resource limit on merged CTF: strings.
    InternalCtfMaxStrings = "BALD_INTERNAL_CTF_MAX_STRINGS",
    /// Resource limit on merged CTF: types.
    InternalCtfMaxTypes = "BALD_INTERNAL_CTF_MAX_TYPES",
    /// Resource limit on merged CTF: type references.
    InternalCtfMaxReferences = "BALD_INTERNAL_CTF_MAX_REFERENCES",
    /// Resource limit on merged CTF: dictionaries.
    InternalCtfMaxDictionaries = "BALD_INTERNAL_CTF_MAX_DICTIONARIES",
    /// `eager` counts every relink refusal; `0` disables refusal spacing.
    InternalReplaceSpacing = "BALD_INTERNAL_REPLACE_SPACING",
    /// Prints where lazily built shared-library definition maps are first needed.
    InternalDefsTrace = "BALD_INTERNAL_DEFS_TRACE",
    /// `1`: extract archive members in LLD's order even where the order-free
    /// plan would apply.
    InternalOrderedDrain = "BALD_INTERNAL_ORDERED_DRAIN",
    /// `1`: compute the order-free extraction plan, then check it against the
    /// ordered drain's member set instead of using it.
    InternalVerifyUnordered = "BALD_INTERNAL_VERIFY_UNORDERED",
    /// Names one section whose ICF equivalence hash is explained on stderr.
    InternalEquivExplain = "BALD_INTERNAL_EQUIV_EXPLAIN",
    /// `0`: the incremental layout only when asked for, for tests and
    /// benchmarks that compare links with other linkers' or older Bald's.
    InternalTestDefaultIncremental = "BALD_INTERNAL_TEST_DEFAULT_INCREMENTAL",
    // Test hooks: read only by a build with the `test-hooks` feature.
    /// Forces an incremental code-reserve level, for tests of small images.
    InternalTestIncrementalCodeLevel = "BALD_INTERNAL_TEST_INCREMENTAL_CODE_LEVEL",
    /// Narrows the AArch64 (and ARM, PowerPC) branch range to force thunks.
    InternalTestAarch64BranchRange = "BALD_INTERNAL_TEST_AARCH64_BRANCH_RANGE",
    /// `0` keeps PE relinks to the in-place patch.
    InternalTestPeReplace = "BALD_INTERNAL_TEST_PE_REPLACE",
    /// `1` aborts a patch commit just before its final cache marker.
    InternalTestCommitCrash = "BALD_INTERNAL_TEST_COMMIT_CRASH",
    /// A program that checks each output; see [`crate::verify_output`].
    InternalVerifyOutput = "BALD_INTERNAL_VERIFY_OUTPUT",

    // Handshakes between Bald processes.
    /// Control data accompanying the library's isolated link request.
    InternalLinkRequest = "BALD_INTERNAL_LINK_REQUEST",
    /// The program name supplied by an argument-based library caller.
    InternalLinkProgram = "BALD_INTERNAL_LINK_PROGRAM",
    /// Private result destination for an isolated library request.
    InternalLinkResult = "BALD_INTERNAL_LINK_RESULT",
    /// Set by Bald's GCC LTO wrapper for its MAKE helper.
    InternalGccMakeRoute = "BALD_INTERNAL_GCC_MAKE_ROUTE",
    /// Windows: the handle a link worker reports completion on.
    InternalEarlyExitWorker = "BALD_INTERNAL_EARLY_EXIT_WORKER",

    // Toolchain and platform conventions.
    /// Program search.
    Path = "PATH",
    /// MSVC library search path.
    Lib = "LIB",
    /// lld-link options read before the command line.
    Link = "LINK",
    /// lld-link options read before `LINK`.
    UnderscoreLink = "_LINK_",
    /// Shared-library search (GNU ld `-rpath-link` emulation).
    LdLibraryPath = "LD_LIBRARY_PATH",
    /// Shared-library search and the default run path (GNU ld).
    LdRunPath = "LD_RUN_PATH",
    /// Default ELF emulation (GNU ld).
    LdEmulation = "LDEMULATION",
    /// Reproducible timestamps.
    SourceDateEpoch = "SOURCE_DATE_EPOCH",
    /// LLD's `--reproduce=` from the environment.
    LldReproduce = "LLD_REPRODUCE",
    /// ld64's reproducible debug-map timestamps.
    ZeroArDate = "ZERO_AR_DATE",
    /// The GCC driver that ran the linker.
    CollectGcc = "COLLECT_GCC",
    /// The GCC driver's options.
    CollectGccOptions = "COLLECT_GCC_OPTIONS",
    /// GCC's LTO wrapper.
    CollectLtoWrapper = "COLLECT_LTO_WRAPPER",
    /// GCC's program search.
    CompilerPath = "COMPILER_PATH",
    /// GCC's installation prefix.
    GccExecPrefix = "GCC_EXEC_PREFIX",
    /// GCC's library search.
    LibraryPath = "LIBRARY_PATH",
    /// GCC's `-fcompare-debug` mode.
    GccCompareDebug = "GCC_COMPARE_DEBUG",
    /// Set when running under make; the GCC LTO route then defers to it.
    Make = "MAKE",
    /// glibc allocator tuning passed on to GCC LTO children.
    GlibcTunables = "GLIBC_TUNABLES",
    /// LLVM's producer override, which invalidates bitcode symbol tables.
    LlvmOverrideProducer = "LLVM_OVERRIDE_PRODUCER",
    /// Unix cache root for the embedded LTO helper.
    XdgCacheHome = "XDG_CACHE_HOME",
    /// Unix fallback cache root.
    Home = "HOME",
    /// Windows cache root for the embedded LTO helper.
    LocalAppData = "LOCALAPPDATA",
    /// Windows LLVM installation roots.
    ProgramW6432 = "ProgramW6432",
    /// Windows LLVM installation roots.
    ProgramFiles = "ProgramFiles",
    /// Windows LLVM installation roots.
    ProgramFilesX86 = "ProgramFiles(x86)",
}

impl Var {
    pub fn from_name(name: &str) -> Option<Var> {
        Self::ALL.iter().copied().find(|var| var.name() == name)
    }
}

pub fn get(var: Var) -> Option<OsString> {
    std::env::var_os(var.name())
}

/// The value as Unicode; a non-Unicode value reads as unset. For the
/// toolchain conventions only: Bald's own variables have parsers below.
pub fn get_string(var: Var) -> Option<String> {
    std::env::var(var.name()).ok()
}

/// Remove `var` from this process's environment.
///
/// # Safety
///
/// No other thread may read or write the environment concurrently.
pub unsafe fn remove(var: Var) {
    // SAFETY: the caller upholds the single-threaded requirement.
    unsafe { std::env::remove_var(var.name()) };
}

/// Whether mimalloc's `option` (for example `ALLOW_THP`) is set. Mimalloc
/// matches `MIMALLOC_<option>` case-insensitively.
pub fn mimalloc_set(option: &str) -> bool {
    std::env::vars_os().any(|(name, _)| {
        name.to_str().is_some_and(|name| {
            let (prefix, rest) = name.as_bytes().split_at_checked("MIMALLOC_".len()).unwrap_or_default();
            prefix.eq_ignore_ascii_case(b"MIMALLOC_") && rest.eq_ignore_ascii_case(option.as_bytes())
        })
    })
}

/// A Bald variable's value that its parser refused.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnvError {
    var: Var,
    value: OsString,
    expected: &'static str,
}

impl EnvError {
    #[cfg(test)]
    fn var(&self) -> Var {
        self.var
    }
}

impl std::fmt::Display for EnvError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = self.var.name();
        if self.value.is_empty() {
            write!(f, "{name} is empty: unset it, or set it to {}", self.expected)
        } else {
            write!(f, "invalid {name}={:?}: expected {}", self.value.to_string_lossy(), self.expected)
        }
    }
}

impl std::error::Error for EnvError {}

type Parsed<T> = Result<T, EnvError>;

/// Every Bald variable's value, parsed as the link will read it: the first
/// refused value, if any. Links run this before reading the environment, so
/// the readers below can trust what they find; Bald's own handshakes between
/// its processes are left to the code that writes them.
pub fn check() -> Result<(), EnvError> {
    link_workers(false, false, false)?;
    check_incremental(false)?;
    check_always()
}

/// Validate settings that have no command-line override.
pub fn check_always() -> Result<(), EnvError> {
    switch(Var::LargePages)?;
    ctf_limits_value()?;
    replace_spacing_value()?;
    defs_trace_value()?;
    equiv_explain_value()?;
    incremental_code_level_value()?;
    switch(Var::InternalTestDefaultIncremental)?;
    branch_range_value(hook(Var::InternalTestAarch64BranchRange))?;
    hook_switch(Var::InternalTestPeReplace)?;
    hook_switch(Var::InternalTestCommitCrash)?;
    verify_output_value()?;
    Ok(())
}

/// A value [`check`] would have refused, met by a reader after it.
#[cold]
fn checked<T>(result: Parsed<T>) -> T {
    result.unwrap_or_else(|error| panic!("{error} (the environment changed after bald_env::check)"))
}

fn refuse<T>(var: Var, value: OsString, expected: &'static str) -> Parsed<T> {
    Err(EnvError { var, value, expected })
}

/// The value of `var`, which may be unset but not empty.
fn present(var: Var, value: Option<OsString>, expected: &'static str) -> Parsed<Option<OsString>> {
    match value {
        Some(value) if value.is_empty() => refuse(var, value, expected),
        value => Ok(value),
    }
}

/// What the value of `var` stands for: one of `allowed`'s words, spelled exactly.
fn words<T: Copy>(var: Var, allowed: &[(&str, T)], expected: &'static str) -> Parsed<Option<T>> {
    words_value(var, get(var), allowed, expected)
}

fn words_value<T: Copy>(
    var: Var,
    value: Option<OsString>,
    allowed: &[(&str, T)],
    expected: &'static str,
) -> Parsed<Option<T>> {
    let Some(value) = present(var, value, expected)? else {
        return Ok(None);
    };
    match allowed.iter().find(|&&(word, _)| value == word) {
        Some(&(_, meaning)) => Ok(Some(meaning)),
        None => refuse(var, value, expected),
    }
}

/// An on/off switch: `0` or `1`, or unset.
fn switch(var: Var) -> Parsed<Option<bool>> {
    switch_value(var, get(var))
}

fn switch_value(var: Var, value: Option<OsString>) -> Parsed<Option<bool>> {
    words_value(var, value, &[("0", false), ("1", true)], "0 or 1")
}

/// A test hook's value. The hooks change what a link writes, or run a program
/// after it, so only a build with the `test-hooks` feature reads them: a
/// shipped build sees them as unset.
fn hook(var: Var) -> Option<OsString> {
    if cfg!(any(test, feature = "test-hooks")) { get(var) } else { None }
}

fn hook_switch(var: Var) -> Parsed<Option<bool>> {
    switch_value(var, hook(var))
}

/// A decimal count in `range`: ASCII digits only, without a sign, spaces or
/// leading zeros.
fn count(
    var: Var,
    value: Option<OsString>,
    range: std::ops::RangeInclusive<u64>,
    expected: &'static str,
) -> Parsed<Option<u64>> {
    let Some(value) = present(var, value, expected)? else {
        return Ok(None);
    };
    let digits = value.as_encoded_bytes();
    let canonical = digits.iter().all(u8::is_ascii_digit) && (digits == b"0" || digits[0] != b'0');
    match value.to_str().filter(|_| canonical).and_then(|text| text.parse().ok()) {
        Some(number) if range.contains(&number) => Ok(Some(number)),
        _ => refuse(var, value, expected),
    }
}

/// Windows: `BALD_LARGE_PAGES=0` disables large pages. Read without
/// allocating, since the allocator asks; [`check`] refuses any other value
/// but `1`.
#[cfg(windows)]
pub fn large_pages_disabled() -> bool {
    use windows_sys::Win32::System::Environment::GetEnvironmentVariableW;
    let mut setting = [0u16; 2];
    // SAFETY: the name is a static NUL-terminated wide string and the buffer
    // holds the two units passed.
    let length = unsafe { GetEnvironmentVariableW(windows_sys::core::w!("BALD_LARGE_PAGES"), setting.as_mut_ptr(), 2) };
    length == 1 && setting[0] == u16::from(b'0')
}

#[derive(Debug, Eq, PartialEq)]
pub enum CacheMode {
    Default,
    Disabled,
    Path(PathBuf),
}

/// The relink cache mode for a link: `--cache`'s value when the command line
/// gave one, else `BALD_CACHE`'s; `unprovable` turns it off. The cache
/// proves inputs through the current link's path namespace. A redirected special
/// output (`-o /dev/null`) links into a fresh temporary file each time:
/// there is nothing to reuse.
pub fn cache(option: Option<&str>, unprovable: bool) -> CacheMode {
    if unprovable {
        return CacheMode::Disabled;
    }
    match option.map(OsStr::new) {
        Some(value) => cache_word(value).unwrap_or_else(|| panic!("{}", cache_option_error(value))),
        None => checked(cache_mode_value(Var::Cache, get(Var::Cache))),
    }
}

const CACHE_VALUES: &str = "0 or a path";

/// `--cache=VALUE`, which takes what `BALD_CACHE` takes; the parser calls
/// this so a refused value fails the link before it starts.
pub fn check_cache_option(value: &str) -> Result<&str, String> {
    match cache_word(OsStr::new(value)) {
        Some(_) => Ok(value),
        None => Err(cache_option_error(OsStr::new(value))),
    }
}

/// A link has one explicit cache setting. Its environment default is resolved later.
pub fn set_cache_option(option: &mut Option<String>, value: &str) -> Result<(), String> {
    if let Some(previous) = option.as_deref() {
        if previous != value {
            return Err(format!("conflicting --cache values {previous:?} and {value:?}"));
        }
    } else {
        *option = Some(check_cache_option(value)?.to_owned());
    }
    Ok(())
}

fn cache_option_error(value: &OsStr) -> String {
    format!("invalid --cache={value:?}: expected {CACHE_VALUES}")
}

fn cache_mode_value(var: Var, value: Option<OsString>) -> Parsed<CacheMode> {
    let Some(value) = present(var, value, CACHE_VALUES)? else {
        return Ok(CacheMode::Default);
    };
    match cache_word(&value) {
        Some(mode) => Ok(mode),
        None => refuse(var, value, CACHE_VALUES),
    }
}

/// `0` turns the cache off and anything else names it, except an empty
/// value or a word that reads as a switch: `on` would otherwise make a
/// cache file named `on`.
fn cache_word(value: &OsStr) -> Option<CacheMode> {
    let switch = ["1", "on", "off", "true", "false", "yes", "no"];
    Some(match value {
        value if value.is_empty() => return None,
        value if value == "0" => CacheMode::Disabled,
        value if switch.iter().any(|word| value.as_encoded_bytes().eq_ignore_ascii_case(word.as_bytes())) => {
            return None;
        }
        value if !holds_cache(Path::new(value)) => CacheMode::Disabled,
        value => CacheMode::Path(PathBuf::from(value)),
    })
}

/// Whether a relink cache may live at `path`. A device or FIFO
/// (`BALD_CACHE=/dev/null`, `mkfifo out.bald-cache`) holds none: reading a
/// FIFO waits for a writer that never comes, and the rename that stores a
/// cache would replace the node itself.
fn holds_cache(path: &Path) -> bool {
    std::fs::metadata(path).ok().is_none_or(|metadata| metadata.is_file() || metadata.is_dir())
}

/// What the directory of an output's default relink cache adds to the
/// output's name.
pub const CACHE_DIRECTORY_SUFFIX: &str = ".bald-cache.d";

/// The relink cache of `output` when nothing names one:
/// `<output>.bald-cache.d/<name>.bald-cache`, unless a device or FIFO sits
/// at either name. The cache and the side files named after it (a dozen
/// of them, each written to a temporary and renamed) have a directory of
/// their own: in the output's, a parallel build's links queued on its lock
/// (Firedancer's 497 links at -j96 took 1.29 s instead of 0.92).
pub fn default_cache_path(output: &Path) -> Option<PathBuf> {
    let name = output.file_name()?;
    let mut directory = output.as_os_str().to_owned();
    directory.push(CACHE_DIRECTORY_SUFFIX);
    let directory = PathBuf::from(directory);
    let mut file = name.to_owned();
    file.push(".bald-cache");
    let path = directory.join(file);
    let holds_directory = std::fs::metadata(&directory).ok().is_none_or(|metadata| metadata.is_dir());
    (holds_directory && holds_cache(&path)).then_some(path)
}

/// Make the directory of `cache`, a [`default_cache_path`], if it is
/// missing. Its first link also removes what an older bald kept beside the
/// output (`<output>.bald-cache` and the side files named after it), which
/// no link reads any more. Another cache is left alone. Best effort.
pub fn prepare_cache_directory(cache: &Path) {
    let Some(directory) = cache.parent() else {
        return;
    };
    let Some(output) =
        directory.file_name().and_then(OsStr::to_str).and_then(|name| name.strip_suffix(CACHE_DIRECTORY_SUFFIX))
    else {
        return;
    };
    // Looked up first: making a directory locks its parent, and the links
    // of a parallel build share that.
    if std::fs::symlink_metadata(directory).is_ok() || std::fs::create_dir(directory).is_err() {
        return;
    }
    let parent = directory.parent().filter(|parent| !parent.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let earlier = format!("{output}.bald-cache");
    if !std::fs::symlink_metadata(parent.join(&earlier)).is_ok_and(|metadata| metadata.is_file()) {
        return;
    }
    let Ok(entries) = std::fs::read_dir(parent) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        // A WebAssembly link's recording lock stays: another link may hold it.
        let side = name.strip_prefix(&earlier).is_some_and(|rest| rest.is_empty() || rest.starts_with('.'));
        if !side || name.ends_with(".lock") || name == directory.file_name().and_then(OsStr::to_str).unwrap_or_default()
        {
            continue;
        }
        let path = entry.path();
        let _ = if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            std::fs::remove_dir_all(path)
        } else {
            std::fs::remove_file(path)
        };
    }
}

/// `BALD_LTO_ADAPTER`: the LLVM LTO helper's path.
pub fn lto_adapter() -> Option<PathBuf> {
    // A validated explicit helper can leave a malformed fallback unused.
    lto_adapter_value(get(Var::LtoAdapter)).ok().flatten()
}

fn lto_adapter_value(value: Option<OsString>) -> Parsed<Option<PathBuf>> {
    Ok(present(Var::LtoAdapter, value, "a path")?.map(PathBuf::from))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LayoutConfig {
    pub aarch64_branch_range: i64,
}

pub fn layout() -> LayoutConfig {
    LayoutConfig { aarch64_branch_range: checked(branch_range_value(hook(Var::InternalTestAarch64BranchRange))) }
}

/// The most workers `--threads` and `BALD_THREADS` may ask for: a bound on
/// user-controlled pool allocation before Rayon reserves per-worker state,
/// still wider than current supported hardware.
pub const MAX_THREADS: usize = 4096;

/// What `BALD_THREADS` asks for: a worker count, or nothing.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WorkerConfig(Option<usize>);

impl WorkerConfig {
    pub fn threads(self) -> Option<usize> {
        self.0
    }

    pub fn configured(self) -> bool {
        self.0.is_some()
    }
}

pub fn workers() -> WorkerConfig {
    checked(worker_config_value(get(Var::Threads)))
}

/// Validate defaults only when the parsed command leaves them in effect.
pub fn link_workers(cache: bool, threads: bool, lto_adapter: bool) -> Result<WorkerConfig, EnvError> {
    if !cache {
        cache_mode_value(Var::Cache, get(Var::Cache))?;
    }
    let workers = if threads { WorkerConfig::default() } else { worker_config_value(get(Var::Threads))? };
    if !lto_adapter {
        lto_adapter_value(get(Var::LtoAdapter))?;
    }
    Ok(workers)
}

fn worker_config_value(value: Option<OsString>) -> Parsed<WorkerConfig> {
    let threads = count(Var::Threads, value, 1..=MAX_THREADS as u64, "a count from 1 to 4096")?;
    Ok(WorkerConfig(threads.map(|threads| threads as usize)))
}

/// The AArch64 `b`/`bl` reach. Tests may narrow it to force veneers and
/// thunks; widening it would emit branches the hardware cannot take.
const AARCH64_BRANCH_RANGE: i64 = 1 << 27;

fn branch_range_value(value: Option<OsString>) -> Parsed<i64> {
    let range = count(
        Var::InternalTestAarch64BranchRange,
        value,
        1..=AARCH64_BRANCH_RANGE as u64,
        "a positive integer up to 134217728",
    )?;
    Ok(range.map_or(AARCH64_BRANCH_RANGE, |range| range as i64))
}

/// Overrides of the merged-CTF resource limits; `None` keeps a default.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CtfLimits {
    pub bytes: Option<usize>,
    pub strings: Option<usize>,
    pub types: Option<usize>,
    pub references: Option<usize>,
    pub dictionaries: Option<usize>,
}

pub fn ctf_limits() -> CtfLimits {
    checked(ctf_limits_value())
}

fn ctf_limits_value() -> Parsed<CtfLimits> {
    let limit = |var, most| -> Parsed<Option<usize>> {
        Ok(count(var, get(var), 1..=most, "a positive integer that fits the limit")?.map(|n| n as usize))
    };
    let most = usize::MAX as u64;
    Ok(CtfLimits {
        bytes: limit(Var::InternalCtfMaxBytes, most)?,
        strings: limit(Var::InternalCtfMaxStrings, most)?,
        // A CTF type ID has 31 bits.
        types: limit(Var::InternalCtfMaxTypes, 0x7fff_ffff)?,
        references: limit(Var::InternalCtfMaxReferences, most)?,
        dictionaries: limit(Var::InternalCtfMaxDictionaries, most)?,
    })
}

/// How a relink spaces out patch attempts after refusals.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReplaceSpacing {
    /// Unset: spaced by how recent refusals came.
    Spaced,
    /// `eager`: every refusal counts, however soon it came.
    Eager,
    /// `0`: no spacing, so no link's choice follows from another's timing.
    Off,
}

pub fn replace_spacing() -> ReplaceSpacing {
    checked(replace_spacing_value())
}

fn replace_spacing_value() -> Parsed<ReplaceSpacing> {
    let allowed = [("0", ReplaceSpacing::Off), ("eager", ReplaceSpacing::Eager)];
    Ok(words(Var::InternalReplaceSpacing, &allowed, "0 or eager")?.unwrap_or(ReplaceSpacing::Spaced))
}

/// `BALD_INTERNAL_DEFS_TRACE=1`: report where shared-library definition maps
/// are first built.
pub fn defs_trace() -> bool {
    checked(defs_trace_value())
}

fn defs_trace_value() -> Parsed<bool> {
    Ok(switch(Var::InternalDefsTrace)?.unwrap_or(false))
}

/// `BALD_INTERNAL_ORDERED_DRAIN=1`: never plan archive extraction out of order.
pub fn ordered_drain() -> bool {
    checked(switch(Var::InternalOrderedDrain).map(|value| value.unwrap_or(false)))
}

/// `BALD_INTERNAL_VERIFY_UNORDERED=1`: check an order-free extraction plan
/// against the ordered drain.
pub fn verify_unordered() -> bool {
    checked(switch(Var::InternalVerifyUnordered).map(|value| value.unwrap_or(false)))
}

/// The section whose ICF equivalence hash is explained on stderr.
pub fn equiv_explain() -> Option<OsString> {
    checked(equiv_explain_value())
}

fn equiv_explain_value() -> Parsed<Option<OsString>> {
    present(Var::InternalEquivExplain, get(Var::InternalEquivExplain), "a section name")
}

/// The highest incremental code-reserve level; `bald-input-types` has one
/// level more than this.
pub const MAX_INCREMENTAL_CODE_LEVEL: u8 = 3;

/// `BALD_INCREMENTAL`: the incremental layout on or off, as
/// `--incremental` and `--no-incremental` ask, for a link whose command line
/// gives neither; `None` leaves it to the link's defaults.
pub fn incremental() -> Option<bool> {
    // Parsing has yet to determine whether the command overrides the default.
    switch(Var::Incremental).ok().flatten()
}

pub fn check_incremental(explicit: bool) -> Result<(), EnvError> {
    if !explicit {
        switch(Var::Incremental)?;
    }
    Ok(())
}

/// Whether a link without `--[no-]incremental` may take the incremental
/// layout by default (`BALD_INTERNAL_TEST_DEFAULT_INCREMENTAL=0`: not).
pub fn default_incremental() -> bool {
    checked(switch(Var::InternalTestDefaultIncremental)).unwrap_or(true)
}

/// A forced incremental code-reserve level, for tests of small images.
pub fn incremental_code_level() -> Option<u8> {
    checked(incremental_code_level_value())
}

fn incremental_code_level_value() -> Parsed<Option<u8>> {
    let var = Var::InternalTestIncrementalCodeLevel;
    let level = count(var, hook(var), 0..=u64::from(MAX_INCREMENTAL_CODE_LEVEL), "a level from 0 to 3")?;
    Ok(level.map(|level| level as u8))
}

/// ld64's reproducible debug-map timestamps; only the exact value `0` opts
/// out, as with ld64.lld.
pub fn macho_zero_ar_date() -> bool {
    get(Var::ZeroArDate).is_none_or(|value| value != "0")
}

/// Whether a PE relink may re-place changed objects. Tests set
/// `BALD_INTERNAL_TEST_PE_REPLACE=0` to prove the in-place patch alone.
pub fn pe_replace() -> bool {
    checked(hook_switch(Var::InternalTestPeReplace)).unwrap_or(true)
}

/// Whether a patch commit aborts just before its final cache marker. Tests
/// set `BALD_INTERNAL_TEST_COMMIT_CRASH=1` to prove such a crash fails closed.
pub fn commit_crash() -> bool {
    checked(hook_switch(Var::InternalTestCommitCrash)).unwrap_or(false)
}

/// The program that checks every output a test link writes, from
/// `BALD_INTERNAL_VERIFY_OUTPUT`. Test runs set it to make each link run in a
/// child process and hand its command line to the program afterwards.
pub fn verify_output() -> Option<OsString> {
    checked(verify_output_value())
}

fn verify_output_value() -> Parsed<Option<OsString>> {
    present(Var::InternalVerifyOutput, hook(Var::InternalVerifyOutput), "a program")
}

/// The variable `verify_output` reads, which the checked child must not see.
pub const VERIFY_OUTPUT: &str = Var::InternalVerifyOutput.name();

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_unique_and_round_trip() {
        for &var in Var::ALL {
            assert_eq!(Var::from_name(var.name()), Some(var));
        }
        assert_eq!(Var::from_name("BALD_NOT_A_VARIABLE"), None);
        let mut names: Vec<_> = Var::ALL.iter().map(|var| var.name()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), Var::ALL.len());
    }

    fn os(text: &str) -> Option<OsString> {
        Some(OsString::from(text))
    }

    #[test]
    fn cache_takes_zero_or_a_path_and_refuses_switch_words() {
        let cache = |text: Option<OsString>| cache_mode_value(Var::Cache, text);
        assert_eq!(cache(None), Ok(CacheMode::Default));
        assert_eq!(cache(os("0")), Ok(CacheMode::Disabled));
        assert_eq!(cache(os("/tmp/shared.cache")), Ok(CacheMode::Path(PathBuf::from("/tmp/shared.cache"))));
        assert_eq!(cache(os("cache-dir")), Ok(CacheMode::Path(PathBuf::from("cache-dir"))));
        for refused in ["", "1", "on", "OFF", "off", "True", "false", "yes", "no"] {
            let error = cache(os(refused)).unwrap_err();
            assert_eq!(error.var(), Var::Cache, "{refused:?}");
        }
    }

    #[test]
    fn cache_option_takes_what_the_variable_takes() {
        for value in ["0", "/tmp/shared.cache", "cache-dir"] {
            assert_eq!(check_cache_option(value), Ok(value), "{value:?}");
            let from_variable = cache_mode_value(Var::Cache, os(value)).unwrap();
            assert_eq!(cache(Some(value), false), from_variable, "{value:?}");
        }
        for refused in ["", "1", "on", "OFF", "off", "True", "false", "yes", "no"] {
            assert!(check_cache_option(refused).is_err(), "{refused:?}");
            assert!(cache_mode_value(Var::Cache, os(refused)).is_err(), "{refused:?}");
        }
        assert_eq!(check_cache_option("on"), Err(r#"invalid --cache="on": expected 0 or a path"#.to_owned()));
        assert_eq!(cache(Some("cache-dir"), true), CacheMode::Disabled);
    }

    #[test]
    fn errors_name_the_variable_and_what_it_takes() {
        let error = cache_mode_value(Var::Cache, os("on")).unwrap_err();
        assert_eq!(error.to_string(), r#"invalid BALD_CACHE="on": expected 0 or a path"#);
        let error = cache_mode_value(Var::Cache, os("")).unwrap_err();
        assert_eq!(error.to_string(), "BALD_CACHE is empty: unset it, or set it to 0 or a path");
    }

    #[test]
    fn words_must_be_spelled_exactly() {
        let large_pages = |text| words_value(Var::LargePages, os(text), &[("0", false), ("1", true)], "0 or 1");
        assert_eq!(large_pages("0"), Ok(Some(false)));
        assert_eq!(large_pages("1"), Ok(Some(true)));
        for refused in ["", "off", "00", "true", "2"] {
            assert!(large_pages(refused).is_err(), "{refused:?}");
        }
        assert_eq!(words_value(Var::LargePages, None, &[("0", false), ("1", true)], "0 or 1"), Ok(None));
    }

    #[cfg(unix)]
    #[test]
    fn a_device_or_fifo_cache_path_disables_the_cache() {
        assert_eq!(cache_mode_value(Var::Cache, os("/dev/null")), Ok(CacheMode::Disabled));
        let directory = std::env::temp_dir().join(format!("bald-env-fifo-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let fifo = directory.join("cache");
        let made = std::process::Command::new("mkfifo").arg(&fifo).status().is_ok_and(|status| status.success());
        if made {
            assert_eq!(cache_mode_value(Var::Cache, Some(fifo.clone().into_os_string())), Ok(CacheMode::Disabled));
        }
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_device_or_fifo_beside_the_output_disables_the_default_cache() {
        let directory = std::env::temp_dir().join(format!("bald-env-default-fifo-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let output = directory.join("out");
        assert_eq!(default_cache_path(&output), Some(directory.join("out.bald-cache.d/out.bald-cache")));
        let made = std::process::Command::new("mkfifo")
            .arg(directory.join("out.bald-cache.d"))
            .status()
            .is_ok_and(|status| status.success());
        if made {
            assert_eq!(default_cache_path(&output), None);
        }
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn the_first_link_with_a_cache_directory_removes_the_earlier_layouts_files() {
        let directory = tempfile_directory("bald-env-cache-directory");
        let at = |name: &str| directory.join(name);
        for name in [
            "out",
            "out.bald-cache",
            "out.bald-cache.elf-churn",
            "out.bald-cache.lock",
            "other.bald-cache",
            "out.bald-cachex",
        ] {
            std::fs::write(at(name), b"x").unwrap();
        }
        std::fs::create_dir(at("out.bald-cache.thinlto")).unwrap();
        let cache = default_cache_path(&at("out")).unwrap();
        prepare_cache_directory(&cache);
        assert!(at("out.bald-cache.d").is_dir());
        for (name, kept) in [
            ("out", true),
            ("out.bald-cache", false),
            ("out.bald-cache.elf-churn", false),
            ("out.bald-cache.thinlto", false),
            ("out.bald-cache.lock", true),
            ("other.bald-cache", true),
            ("out.bald-cachex", true),
        ] {
            assert_eq!(at(name).exists(), kept, "{name}");
        }
        // A directory already made is left as it is.
        std::fs::write(cache.with_extension("bald-cache.elf-churn"), b"x").unwrap();
        prepare_cache_directory(&cache);
        assert!(cache.with_extension("bald-cache.elf-churn").exists());
        std::fs::remove_dir_all(&directory).unwrap();
    }

    fn tempfile_directory(name: &str) -> PathBuf {
        let directory = std::env::temp_dir().join(format!("{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        directory
    }

    #[test]
    fn worker_count_is_a_canonical_positive_integer() {
        assert_eq!(worker_config_value(None), Ok(WorkerConfig::default()));
        assert_eq!(worker_config_value(os("12")), Ok(WorkerConfig(Some(12))));
        // As `--threads` does: a count past the bound is refused, not capped.
        assert_eq!(worker_config_value(os(&MAX_THREADS.to_string())), Ok(WorkerConfig(Some(MAX_THREADS))));
        let past = (MAX_THREADS + 1).to_string();
        let error = worker_config_value(os(&past)).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(r#"invalid BALD_THREADS="{past}": expected a count from 1 to {MAX_THREADS}"#)
        );
        for refused in ["", "not-a-number", "0", "-4", "+4", "04", " 4", "4 ", "1e3", "0x10", "99999999999999999999999"]
        {
            assert!(worker_config_value(os(refused)).is_err(), "{refused:?}");
        }
    }

    #[test]
    fn branch_range_can_only_narrow() {
        assert_eq!(branch_range_value(None), Ok(1 << 27));
        assert_eq!(branch_range_value(os("1048576")), Ok(1 << 20));
        assert_eq!(branch_range_value(os("134217728")), Ok(1 << 27));
        for refused in ["0", "-1", "134217729", "1099511627776", ""] {
            assert!(branch_range_value(os(refused)).is_err(), "{refused:?}");
        }
    }

    #[test]
    fn counts_respect_their_range() {
        let types = |text| count(Var::InternalCtfMaxTypes, os(text), 1..=0x7fff_ffff, "a count");
        assert_eq!(types("2147483647"), Ok(Some(0x7fff_ffff)));
        assert!(types("2147483648").is_err());
        let level = |text| count(Var::InternalTestIncrementalCodeLevel, os(text), 0..=3, "a level");
        assert_eq!(level("0"), Ok(Some(0)));
        assert_eq!(level("3"), Ok(Some(3)));
        assert!(level("4").is_err());
        assert!(level("00").is_err());
    }

    #[test]
    fn check_passes_with_no_bald_variables_set() {
        assert_eq!(check(), Ok(()));
    }

    #[cfg(unix)]
    #[test]
    fn non_unicode_worker_count_is_rejected() {
        use std::os::unix::ffi::OsStringExt as _;

        assert!(worker_config_value(Some(OsString::from_vec(vec![0xff]))).is_err());
    }
}
