//! Typed environment configuration read at process-entry boundaries.
//!
//! Bald snapshots ordinary controls at process entry and passes those values
//! through the linker. Compiler-plugin handshakes that inherently require
//! process environment changes use scoped snapshots from this crate.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

pub const GCC_MAKE_WRAPPER_ENV: &str = "BALD_INTERNAL_GCC_MAKE_WRAPPER";
pub const GCC_MAKE_REAL_ENV: &str = "BALD_INTERNAL_GCC_MAKE_REAL";
pub const GCC_MAKE_CRITICAL_CPUS_ENV: &str = "BALD_INTERNAL_GCC_CRITICAL_CPUS";
pub const GCC_MAKE_OTHER_CPUS_ENV: &str = "BALD_INTERNAL_GCC_OTHER_CPUS";

/// Exact inherited values of a fixed set of environment variables.
/// Dropping the snapshot restores every value, including absence and
/// non-Unicode contents.
#[must_use = "dropping the snapshot immediately restores the captured variables"]
pub struct ScopedVariables<const N: usize> {
    saved: [(&'static str, Option<OsString>); N],
}

impl<const N: usize> ScopedVariables<N> {
    /// Capture variables before a serial section mutates the process
    /// environment.
    ///
    /// # Safety
    ///
    /// The caller must ensure no other thread accesses the environment while
    /// this capture or its eventual restoration runs. The same requirement
    /// applies to any mutations performed between those operations.
    pub unsafe fn capture(names: [&'static str; N]) -> Self {
        Self {
            saved: names.map(|name| (name, std::env::var_os(name))),
        }
    }
}

impl<const N: usize> Drop for ScopedVariables<N> {
    fn drop(&mut self) {
        // SAFETY: constructing the snapshot requires exclusive environment
        // access for its entire lifetime, including this restoration.
        unsafe {
            for (name, value) in &self.saved {
                if let Some(value) = value {
                    std::env::set_var(name, value);
                } else {
                    std::env::remove_var(name);
                }
            }
        }
    }
}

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

fn parse<T: std::str::FromStr>(name: &str) -> Option<T> {
    std::env::var(name).ok()?.parse().ok()
}

fn nonempty_string(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

pub fn cache() -> CacheMode {
    cache_mode_value(std::env::var_os("BALD_CACHE"))
}

fn cache_mode_value(value: Option<OsString>) -> CacheMode {
    match value {
        None => CacheMode::Default,
        Some(value) if value == "0" || value == "off" => CacheMode::Disabled,
        Some(value) => CacheMode::Path(PathBuf::from(value)),
    }
}

fn bin_path() -> BinPath {
    bin_path_value(std::env::var("BALD_BIN_PATH").ok().as_deref())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LayoutConfig {
    pub bin_path: BinPath,
    pub aarch64_branch_range: i64,
}

pub fn layout() -> LayoutConfig {
    LayoutConfig {
        bin_path: bin_path(),
        aarch64_branch_range: aarch64_branch_range(),
    }
}

fn bin_path_value(value: Option<&str>) -> BinPath {
    match value {
        Some("serial") => BinPath::Serial,
        Some("parallel") => BinPath::Parallel,
        _ => BinPath::Automatic,
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WorkerConfig {
    threads: Option<usize>,
    configured: bool,
}

impl WorkerConfig {
    pub fn threads(self) -> Option<usize> {
        self.threads
    }

    pub fn configured(self) -> bool {
        self.configured
    }
}

pub fn workers() -> WorkerConfig {
    let raw = std::env::var_os("RAYON_NUM_THREADS");
    WorkerConfig {
        threads: raw
            .as_deref()
            .and_then(OsStr::to_str)
            .and_then(|value| value.parse().ok()),
        configured: raw.is_some(),
    }
}

fn aarch64_branch_range() -> i64 {
    parse("BALD_AARCH64_BRANCH_RANGE").unwrap_or(1 << 27)
}

#[derive(Debug, Default)]
pub struct RouteConfig {
    directory: Option<PathBuf>,
    pool_lifecycle: Option<OsString>,
    workload_id: Option<String>,
    bootstrap_threads: Option<usize>,
}

impl RouteConfig {
    pub fn directory(&self) -> Option<&Path> {
        self.directory.as_deref()
    }

    pub fn pool_lifecycle(&self) -> Option<&OsStr> {
        self.pool_lifecycle.as_deref()
    }

    pub fn workload_id(&self) -> Option<&str> {
        self.workload_id.as_deref()
    }

    pub fn bootstrap_threads(&self) -> Option<usize> {
        self.bootstrap_threads
    }
}

pub fn route() -> RouteConfig {
    let directory = std::env::var_os("BALD_ROUTE_DIR")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from);
    if directory.is_none() {
        return RouteConfig::default();
    }
    RouteConfig {
        directory,
        pool_lifecycle: std::env::var_os("BALD_ROUTE_POOL_LIFECYCLE"),
        workload_id: nonempty_string("BALD_ROUTE_WORKLOAD_ID"),
        bootstrap_threads: parse("BALD_ROUTE_BOOTSTRAP_THREADS").filter(|&value: &usize| value > 0),
    }
}

pub struct GccMakeWrapper {
    real: Option<OsString>,
    cpu_sets: Option<(String, String)>,
}

impl GccMakeWrapper {
    pub fn real(&self) -> Option<&OsStr> {
        self.real.as_deref()
    }

    pub fn cpu_sets(&self) -> Option<(&str, &str)> {
        self.cpu_sets
            .as_ref()
            .map(|(critical, other)| (critical.as_str(), other.as_str()))
    }
}

/// Snapshot the GCC subprocess handshake without touching ordinary linker
/// controls. `None` means this is a normal linker invocation.
pub fn gcc_make_wrapper() -> Option<GccMakeWrapper> {
    present(GCC_MAKE_WRAPPER_ENV).then(|| GccMakeWrapper {
        real: std::env::var_os(GCC_MAKE_REAL_ENV),
        cpu_sets: std::env::var(GCC_MAKE_CRITICAL_CPUS_ENV)
            .ok()
            .zip(std::env::var(GCC_MAKE_OTHER_CPUS_ENV).ok()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    static ENVIRONMENT: std::sync::Mutex<()> = std::sync::Mutex::new(());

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

    #[test]
    fn scoped_variables_restore_values_and_absence() {
        const NAME: &str = "BALD_INTERNAL_SCOPED_VARIABLE_TEST";
        let _lock = ENVIRONMENT.lock().unwrap();
        // SAFETY: this test serializes its environment mutations, and the
        // variable is private to this test.
        let _original = unsafe { ScopedVariables::capture([NAME]) };
        unsafe { std::env::remove_var(NAME) };
        {
            let _missing = unsafe { ScopedVariables::capture([NAME]) };
            unsafe { std::env::set_var(NAME, "temporary") };
        }
        assert_eq!(std::env::var_os(NAME), None);

        unsafe { std::env::set_var(NAME, std::ffi::OsStr::new("inherited")) };
        {
            let _inherited = unsafe { ScopedVariables::capture([NAME]) };
            unsafe { std::env::set_var(NAME, "replacement") };
        }
        assert_eq!(
            std::env::var_os(NAME).as_deref(),
            Some(OsStr::new("inherited"))
        );
    }
}
