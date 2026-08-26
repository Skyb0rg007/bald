//! Typed, process-wide environment configuration for the linker.
//!
//! Bald is a one-shot process: environment variables are fixed before entry
//! and never form a live control plane. Each control is parsed lazily at most
//! once, keeping spelling and default semantics out of linker phases without
//! charging startup for unused diagnostics and benchmark overrides.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

pub const GCC_MAKE_WRAPPER_ENV: &str = "BALD_INTERNAL_GCC_MAKE_WRAPPER";
pub const GCC_MAKE_REAL_ENV: &str = "BALD_INTERNAL_GCC_MAKE_REAL";
pub const GCC_MAKE_CRITICAL_CPUS_ENV: &str = "BALD_INTERNAL_GCC_CRITICAL_CPUS";
pub const GCC_MAKE_OTHER_CPUS_ENV: &str = "BALD_INTERNAL_GCC_OTHER_CPUS";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BinPath {
    Automatic,
    Serial,
    Parallel,
}

#[derive(Debug, Eq, PartialEq)]
pub enum CacheMode {
    Default,
    Disabled,
    Path(PathBuf),
}

fn present(name: &str) -> bool {
    std::env::var_os(name).is_some()
}

fn enabled_unless_zero(name: &str) -> bool {
    enabled_unless_zero_value(std::env::var_os(name).as_deref())
}

fn enabled_unless_zero_value(value: Option<&OsStr>) -> bool {
    !value.is_some_and(|value| value == "0")
}

fn parse<T: std::str::FromStr>(name: &str) -> Option<T> {
    std::env::var(name).ok()?.parse().ok()
}

fn nonempty_string(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

macro_rules! presence_flags {
    ($($function:ident => $variable:literal),+ $(,)?) => {$(
        #[inline]
        pub fn $function() -> bool {
            static VALUE: OnceLock<bool> = OnceLock::new();
            *VALUE.get_or_init(|| present($variable))
        }
    )+};
}

presence_flags!(
    stats => "BALD_STATS",
    fork_stats => "BALD_FORK_STATS",
    cache_stats => "BALD_CACHE_STATS",
    layout_stats => "BALD_LAYOUT_STATS",
    bin_stats => "BALD_BIN_STATS",
    gc_stats => "BALD_GC_STATS",
    resolve_stats => "BALD_RESOLVE_STATS",
    extract_stats => "BALD_EXTRACT_STATS",
    lto_stats => "BALD_LTO_STATS",
    write_stats => "BALD_WRITE_STATS",
    icf_stats => "BALD_ICF_STATS",
    memory_stats => "BALD_MEM",
    patch_debug => "BALD_PATCH_DEBUG",
);

macro_rules! default_on_flags {
    ($($function:ident => $variable:literal),+ $(,)?) => {$(
        #[inline]
        pub fn $function() -> bool {
            static VALUE: OnceLock<bool> = OnceLock::new();
            *VALUE.get_or_init(|| enabled_unless_zero($variable))
        }
    )+};
}

default_on_flags!(
    null_relinks => "BALD_NULL",
    patches => "BALD_PATCH",
    fde_groups => "BALD_FDE_GROUPS",
    gc_pipeline => "BALD_GC_PIPELINE",
    performance_cores => "BALD_PCORE",
    fallocate => "BALD_FALLOCATE",
    populate => "BALD_POPULATE",
);

pub fn scan_rmeta() -> bool {
    static VALUE: OnceLock<bool> = OnceLock::new();
    *VALUE.get_or_init(|| std::env::var_os("BALD_SCAN_RMETA").is_some_and(|value| value == "1"))
}

pub fn cache() -> &'static CacheMode {
    static VALUE: OnceLock<CacheMode> = OnceLock::new();
    VALUE.get_or_init(|| cache_mode_value(std::env::var_os("BALD_CACHE")))
}

fn cache_mode_value(value: Option<OsString>) -> CacheMode {
    match value {
        None => CacheMode::Default,
        Some(value) if value == "0" || value == "off" => CacheMode::Disabled,
        Some(value) => CacheMode::Path(PathBuf::from(value)),
    }
}

pub fn bin_path() -> BinPath {
    static VALUE: OnceLock<BinPath> = OnceLock::new();
    *VALUE.get_or_init(|| bin_path_value(std::env::var("BALD_BIN_PATH").ok().as_deref()))
}

fn bin_path_value(value: Option<&str>) -> BinPath {
    match value {
        Some("serial") => BinPath::Serial,
        Some("parallel") => BinPath::Parallel,
        _ => BinPath::Automatic,
    }
}

macro_rules! optional_usize {
    ($function:ident, $variable:literal) => {
        pub fn $function() -> Option<usize> {
            static VALUE: OnceLock<Option<usize>> = OnceLock::new();
            *VALUE.get_or_init(|| parse($variable))
        }
    };
}

optional_usize!(layout_prepopulate_mib, "BALD_LAYOUT_PREPOPULATE_MIB");
optional_usize!(
    layout_prepopulate_threads,
    "BALD_LAYOUT_PREPOPULATE_THREADS"
);
optional_usize!(
    late_sparse_prepopulate_mib,
    "BALD_LATE_SPARSE_PREPOPULATE_MIB"
);
optional_usize!(rayon_threads, "RAYON_NUM_THREADS");

pub fn aarch64_branch_range() -> i64 {
    static VALUE: OnceLock<i64> = OnceLock::new();
    *VALUE.get_or_init(|| parse("BALD_AARCH64_BRANCH_RANGE").unwrap_or(1 << 27))
}

pub fn macho_why_live() -> Option<&'static str> {
    static VALUE: OnceLock<Option<String>> = OnceLock::new();
    VALUE
        .get_or_init(|| std::env::var("BALD_WHYLIVE").ok())
        .as_deref()
}

pub fn route_dir() -> Option<&'static Path> {
    static VALUE: OnceLock<Option<PathBuf>> = OnceLock::new();
    VALUE
        .get_or_init(|| {
            std::env::var_os("BALD_ROUTE_DIR")
                .filter(|value| !value.is_empty())
                .map(PathBuf::from)
        })
        .as_deref()
}

pub fn route_pool_lifecycle() -> Option<&'static OsStr> {
    static VALUE: OnceLock<Option<OsString>> = OnceLock::new();
    VALUE
        .get_or_init(|| std::env::var_os("BALD_ROUTE_POOL_LIFECYCLE"))
        .as_deref()
}

pub fn route_workload_id() -> Option<&'static str> {
    static VALUE: OnceLock<Option<String>> = OnceLock::new();
    VALUE
        .get_or_init(|| nonempty_string("BALD_ROUTE_WORKLOAD_ID"))
        .as_deref()
}

pub fn route_bootstrap_threads() -> Option<usize> {
    static VALUE: OnceLock<Option<usize>> = OnceLock::new();
    *VALUE.get_or_init(|| parse("BALD_ROUTE_BOOTSTRAP_THREADS").filter(|&value: &usize| value > 0))
}

pub fn rayon_threads_configured() -> bool {
    static VALUE: OnceLock<bool> = OnceLock::new();
    *VALUE.get_or_init(|| present("RAYON_NUM_THREADS"))
}

// These subprocess-handshake values are deliberately separate lazy cells.
// The first operation in main probes wrapper mode; it must not snapshot every
// unrelated linker control on ordinary invocations.
pub fn gcc_make_wrapper() -> bool {
    static VALUE: OnceLock<bool> = OnceLock::new();
    *VALUE.get_or_init(|| present(GCC_MAKE_WRAPPER_ENV))
}

pub fn gcc_make_real() -> Option<&'static OsStr> {
    static VALUE: OnceLock<Option<OsString>> = OnceLock::new();
    VALUE
        .get_or_init(|| std::env::var_os(GCC_MAKE_REAL_ENV))
        .as_deref()
}

pub fn gcc_make_cpu_sets() -> Option<(&'static str, &'static str)> {
    static VALUE: OnceLock<Option<(String, String)>> = OnceLock::new();
    VALUE
        .get_or_init(|| {
            Some((
                std::env::var(GCC_MAKE_CRITICAL_CPUS_ENV).ok()?,
                std::env::var(GCC_MAKE_OTHER_CPUS_ENV).ok()?,
            ))
        })
        .as_ref()
        .map(|(critical, other)| (critical.as_str(), other.as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_on_flags_only_reserve_zero() {
        assert!(!enabled_unless_zero_value(Some(OsStr::new("0"))));
        assert!(enabled_unless_zero_value(None));
        assert!(enabled_unless_zero_value(Some(OsStr::new("off"))));
    }

    #[test]
    fn bin_path_rejects_unknown_values() {
        assert_eq!(bin_path_value(Some("serial")), BinPath::Serial);
        assert_eq!(bin_path_value(Some("parallel")), BinPath::Parallel);
        assert_eq!(bin_path_value(Some("typo")), BinPath::Automatic);
    }

    #[test]
    fn cache_mode_distinguishes_disable_from_shared_path() {
        assert_eq!(cache_mode_value(None), CacheMode::Default);
        assert_eq!(
            cache_mode_value(Some(OsString::from("off"))),
            CacheMode::Disabled
        );
        assert_eq!(
            cache_mode_value(Some(OsString::from("/tmp/shared.cache"))),
            CacheMode::Path(PathBuf::from("/tmp/shared.cache"))
        );
    }
}
