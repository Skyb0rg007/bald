//! The one place the linker reads its environment: [`Var`] lists every
//! variable, and typed helpers parse the ones with shared meaning.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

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
    /// ELF behaviour, `gnu` or `lld`, below `--personality=` and the program name.
    Personality = "BALD_PERSONALITY",
    /// The LLVM LTO helper, like `--lto-adapter=PATH`.
    LtoAdapter = "BALD_LTO_ADAPTER",
    /// Windows: off disables large pages; see [`large_pages_disabled`].
    LargePages = "BALD_LARGE_PAGES",
    /// Worker-pool size when `--threads` is absent.
    Threads = "BALD_THREADS",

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
    /// Names one section whose ICF equivalence hash is explained on stderr.
    InternalEquivExplain = "BALD_INTERNAL_EQUIV_EXPLAIN",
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

/// The value as Unicode; a non-Unicode value reads as unset.
pub fn get_string(var: Var) -> Option<String> {
    std::env::var(var.name()).ok()
}

pub fn is_set(var: Var) -> bool {
    get(var).is_some()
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

/// A switch's spelling, in any case: `0`, `off`, `false` or `no` is off;
/// `1`, `on`, `true` or `yes` is on. Anything else is neither.
fn switch(value: &[u8]) -> Option<bool> {
    let is = |words: [&str; 4]| words.iter().any(|word| value.eq_ignore_ascii_case(word.as_bytes()));
    if is(["0", "off", "false", "no"]) {
        Some(false)
    } else if is(["1", "on", "true", "yes"]) {
        Some(true)
    } else {
        None
    }
}

/// Windows: `BALD_LARGE_PAGES=0` (or another [`switch`] spelling of off)
/// disables large pages. Read without allocating, since the allocator asks.
#[cfg(windows)]
pub fn large_pages_disabled() -> bool {
    use windows_sys::Win32::System::Environment::GetEnvironmentVariableW;
    let mut setting = [0u16; 6];
    // SAFETY: the name is a static NUL-terminated wide string and the buffer
    // holds the six units passed.
    let length = unsafe { GetEnvironmentVariableW(windows_sys::core::w!("BALD_LARGE_PAGES"), setting.as_mut_ptr(), 6) };
    // A value that fits returns its length, below the buffer's; a longer one
    // returns the size it needs, and no spelling of a switch is that long.
    large_pages_off(setting.get(..length as usize).unwrap_or_default())
}

#[cfg(any(windows, test))]
fn large_pages_off(value: &[u16]) -> bool {
    let mut bytes = [0u8; 5];
    if value.len() > bytes.len() {
        return false;
    }
    for (byte, &unit) in bytes.iter_mut().zip(value) {
        let Ok(ascii) = u8::try_from(unit) else {
            return false;
        };
        *byte = ascii;
    }
    switch(&bytes[..value.len()]) == Some(false)
}

#[derive(Debug, Eq, PartialEq)]
pub enum CacheMode {
    Default,
    Disabled,
    Path(PathBuf),
}

fn parse<T: std::str::FromStr>(var: Var) -> Option<T> {
    get_string(var)?.parse().ok()
}

/// The relink cache mode for a link; `unprovable` turns it off. The cache
/// proves inputs through the current link's path namespace. A redirected special
/// output (`-o /dev/null`) links into a fresh temporary file each time:
/// there is nothing to reuse.
pub fn cache(unprovable: bool) -> CacheMode {
    if unprovable {
        return CacheMode::Disabled;
    }
    cache_mode_value(get(Var::Cache))
}

fn cache_mode_value(value: Option<OsString>) -> CacheMode {
    match value {
        None => CacheMode::Default,
        // An empty value reads as unset; so do spellings of on, which
        // would otherwise name a cache file `1` or `on`.
        Some(value) if value.is_empty() => CacheMode::Default,
        Some(value) if switch(value.as_encoded_bytes()) == Some(true) => CacheMode::Default,
        Some(value) if switch(value.as_encoded_bytes()) == Some(false) => CacheMode::Disabled,
        Some(value) if !holds_cache(Path::new(&value)) => CacheMode::Disabled,
        Some(value) => CacheMode::Path(PathBuf::from(value)),
    }
}

/// Whether a relink cache may live at `path`. A device or FIFO
/// (`BALD_CACHE=/dev/null`, `mkfifo out.bald-cache`) holds none: reading a
/// FIFO waits for a writer that never comes, and the rename that stores a
/// cache would replace the node itself.
fn holds_cache(path: &Path) -> bool {
    std::fs::metadata(path).ok().is_none_or(|metadata| metadata.is_file() || metadata.is_dir())
}

/// The relink cache beside `output` (`<output>.bald-cache`), unless a
/// device or FIFO already sits there.
pub fn default_cache_path(output: &Path) -> Option<PathBuf> {
    let mut path = output.as_os_str().to_owned();
    path.push(".bald-cache");
    let path = PathBuf::from(path);
    holds_cache(&path).then_some(path)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LayoutConfig {
    pub aarch64_branch_range: i64,
}

pub fn layout() -> LayoutConfig {
    LayoutConfig { aarch64_branch_range: aarch64_branch_range() }
}

/// What `BALD_THREADS` asks for.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WorkerConfig(Workers);

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum Workers {
    #[default]
    Unset,
    /// Set, but not to a positive count.
    Invalid,
    Threads(usize),
}

impl WorkerConfig {
    pub fn threads(self) -> Option<usize> {
        match self.0 {
            Workers::Threads(threads) => Some(threads),
            Workers::Unset | Workers::Invalid => None,
        }
    }

    pub fn configured(self) -> bool {
        self.0 != Workers::Unset
    }

    pub fn invalid(self) -> bool {
        self.0 == Workers::Invalid
    }
}

pub fn workers() -> WorkerConfig {
    worker_config_value(get(Var::Threads))
}

fn worker_config_value(raw: Option<OsString>) -> WorkerConfig {
    let Some(raw) = raw else {
        return WorkerConfig(Workers::Unset);
    };
    let threads = raw.to_str().and_then(|value| value.parse().ok()).filter(|&threads| threads > 0);
    WorkerConfig(threads.map_or(Workers::Invalid, Workers::Threads))
}

/// The AArch64 `b`/`bl` reach. Tests may narrow it to force veneers and
/// thunks; widening it would emit branches the hardware cannot take, so
/// out-of-range values are ignored.
const AARCH64_BRANCH_RANGE: i64 = 1 << 27;

fn aarch64_branch_range() -> i64 {
    branch_range_value(parse(Var::InternalTestAarch64BranchRange))
}

fn branch_range_value(value: Option<i64>) -> i64 {
    value.filter(|range| (1..=AARCH64_BRANCH_RANGE).contains(range)).unwrap_or(AARCH64_BRANCH_RANGE)
}

/// ld64's reproducible debug-map timestamps; only the exact value `0` opts out.
pub fn macho_zero_ar_date() -> bool {
    get(Var::ZeroArDate).is_none_or(|value| value != "0")
}

/// Whether a PE relink may re-place changed objects. Tests set
/// `BALD_INTERNAL_TEST_PE_REPLACE=0` to prove the in-place patch alone.
pub fn pe_replace() -> bool {
    get(Var::InternalTestPeReplace).is_none_or(|value| value != "0")
}

/// Whether a patch commit aborts just before its final cache marker. Tests
/// set `BALD_INTERNAL_TEST_COMMIT_CRASH=1` to prove such a crash fails closed.
pub fn commit_crash() -> bool {
    get(Var::InternalTestCommitCrash).is_some_and(|value| value == "1")
}

/// The program that checks every output a test link writes, from
/// `BALD_INTERNAL_VERIFY_OUTPUT`. Test runs set it to make each link run in a
/// child process and hand its command line to the program afterwards.
pub fn verify_output() -> Option<std::ffi::OsString> {
    get(Var::InternalVerifyOutput).filter(|program| !program.is_empty())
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

    #[test]
    fn cache_mode_distinguishes_disable_from_shared_path() {
        assert_eq!(cache_mode_value(None), CacheMode::Default);
        for off in ["0", "off", "OFF", "false", "no"] {
            assert_eq!(cache_mode_value(Some(OsString::from(off))), CacheMode::Disabled, "{off}");
        }
        for on in ["", "1", "on", "True", "yes"] {
            assert_eq!(cache_mode_value(Some(OsString::from(on))), CacheMode::Default, "{on:?}");
        }
        assert_eq!(
            cache_mode_value(Some(OsString::from("/tmp/shared.cache"))),
            CacheMode::Path(PathBuf::from("/tmp/shared.cache"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_device_or_fifo_cache_path_disables_the_cache() {
        assert_eq!(cache_mode_value(Some(OsString::from("/dev/null"))), CacheMode::Disabled);
        let directory = std::env::temp_dir().join(format!("bald-env-fifo-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let fifo = directory.join("cache");
        let made = std::process::Command::new("mkfifo").arg(&fifo).status().is_ok_and(|status| status.success());
        if made {
            assert_eq!(cache_mode_value(Some(fifo.clone().into_os_string())), CacheMode::Disabled);
        }
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_device_or_fifo_beside_the_output_disables_the_default_cache() {
        let directory = std::env::temp_dir().join(format!("bald-env-default-fifo-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let output = directory.join("out");
        assert_eq!(default_cache_path(&output), Some(directory.join("out.bald-cache")));
        let made = std::process::Command::new("mkfifo")
            .arg(directory.join("out.bald-cache"))
            .status()
            .is_ok_and(|status| status.success());
        if made {
            assert_eq!(default_cache_path(&output), None);
        }
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn large_pages_turn_off_with_any_spelling_of_off() {
        let units = |text: &str| text.encode_utf16().collect::<Vec<_>>();
        for off in ["0", "off", "Off", "false", "no"] {
            assert!(large_pages_off(&units(off)), "{off}");
        }
        for other in ["", "1", "on", "offf", "falsey", "\u{100}"] {
            assert!(!large_pages_off(&units(other)), "{other:?}");
        }
    }

    #[test]
    fn worker_count_requires_a_valid_positive_integer() {
        assert_eq!(worker_config_value(None), WorkerConfig::default());
        assert_eq!(worker_config_value(Some(OsString::from("12"))), WorkerConfig(Workers::Threads(12)));
        for invalid in ["", "not-a-number", "0", "-4"] {
            assert!(worker_config_value(Some(OsString::from(invalid))).invalid());
        }
    }

    #[test]
    fn branch_range_can_only_narrow() {
        assert_eq!(branch_range_value(None), 1 << 27);
        assert_eq!(branch_range_value(Some(1 << 20)), 1 << 20);
        for ignored in [0, -1, (1 << 27) + 1, 1 << 40] {
            assert_eq!(branch_range_value(Some(ignored)), 1 << 27);
        }
    }

    #[cfg(unix)]
    #[test]
    fn non_unicode_worker_count_is_rejected() {
        use std::os::unix::ffi::OsStringExt as _;

        let value = OsString::from_vec(vec![0xff]);
        assert!(worker_config_value(Some(value)).invalid());
    }
}
