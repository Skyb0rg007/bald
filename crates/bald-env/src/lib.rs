//! Typed environment configuration read at process-entry boundaries.
//!
//! Bald snapshots ordinary controls at process entry and passes those values
//! through the linker.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

#[derive(Debug, Eq, PartialEq)]
pub enum CacheMode {
    Default,
    Disabled,
    Path(PathBuf),
}

fn parse<T: std::str::FromStr>(name: &str) -> Option<T> {
    std::env::var(name).ok()?.parse().ok()
}

fn nonempty_string(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

pub fn cache() -> CacheMode {
    // The relink cache proves inputs by the paths it records, and a --chroot
    // link records logical paths the host would stat outside the root.
    // A redirected special output (`-o /dev/null`) links into a fresh
    // temporary file each time: there is nothing to reuse.
    if bald_chroot::root().is_some() || bald_special_output::redirected() {
        return CacheMode::Disabled;
    }
    cache_mode_value(std::env::var_os("BALD_CACHE"))
}

fn cache_mode_value(value: Option<OsString>) -> CacheMode {
    match value {
        None => CacheMode::Default,
        Some(value) if value == "0" || value == "off" => CacheMode::Disabled,
        Some(value) => CacheMode::Path(PathBuf::from(value)),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LayoutConfig {
    pub aarch64_branch_range: i64,
}

pub fn layout() -> LayoutConfig {
    LayoutConfig {
        aarch64_branch_range: aarch64_branch_range(),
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

    pub fn invalid(self) -> bool {
        self.configured && self.threads.is_none()
    }
}

pub fn workers() -> WorkerConfig {
    worker_config_value(std::env::var_os("RAYON_NUM_THREADS"))
}

fn worker_config_value(raw: Option<OsString>) -> WorkerConfig {
    let configured = raw.is_some();
    let threads = raw
        .as_deref()
        .and_then(OsStr::to_str)
        .and_then(|value| value.parse().ok())
        .filter(|&threads| threads > 0);
    WorkerConfig {
        threads,
        configured,
    }
}

fn aarch64_branch_range() -> i64 {
    parse("BALD_INTERNAL_TEST_AARCH64_BRANCH_RANGE").unwrap_or(1 << 27)
}

#[derive(Debug, Default)]
pub struct RouteConfig {
    directory: Option<PathBuf>,
    workload_id: Option<String>,
}

impl RouteConfig {
    pub fn directory(&self) -> Option<&Path> {
        self.directory.as_deref()
    }

    pub fn workload_id(&self) -> Option<&str> {
        self.workload_id.as_deref()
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
        workload_id: nonempty_string("BALD_ROUTE_WORKLOAD_ID"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn worker_count_requires_a_valid_positive_integer() {
        assert_eq!(worker_config_value(None), WorkerConfig::default());
        assert_eq!(
            worker_config_value(Some(OsString::from("12"))),
            WorkerConfig {
                threads: Some(12),
                configured: true,
            }
        );
        for invalid in ["", "not-a-number", "0", "-4"] {
            assert!(worker_config_value(Some(OsString::from(invalid))).invalid());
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
