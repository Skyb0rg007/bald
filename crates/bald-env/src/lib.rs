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

/// The relink cache mode for a link; `unprovable` turns it off. The cache
/// proves inputs through the current link's path namespace. A redirected special
/// output (`-o /dev/null`) links into a fresh temporary file each time:
/// there is nothing to reuse.
pub fn cache(unprovable: bool) -> CacheMode {
    if unprovable {
        return CacheMode::Disabled;
    }
    cache_mode_value(std::env::var_os("BALD_CACHE"))
}

fn cache_mode_value(value: Option<OsString>) -> CacheMode {
    match value {
        None => CacheMode::Default,
        Some(value) if value == "0" || value == "off" => CacheMode::Disabled,
        Some(value) if !holds_cache(Path::new(&value)) => CacheMode::Disabled,
        Some(value) => CacheMode::Path(PathBuf::from(value)),
    }
}

/// Whether a relink cache may live at `path`. A device or FIFO
/// (`BALD_CACHE=/dev/null`, `mkfifo out.bald-cache`) holds none: reading a
/// FIFO waits for a writer that never comes, and the rename that stores a
/// cache would replace the node itself.
fn holds_cache(path: &Path) -> bool {
    std::fs::metadata(path)
        .ok()
        .is_none_or(|metadata| metadata.is_file() || metadata.is_dir())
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

/// The AArch64 `b`/`bl` reach. Tests may narrow it to force veneers and
/// thunks; widening it would emit branches the hardware cannot take, so
/// out-of-range values are ignored.
const AARCH64_BRANCH_RANGE: i64 = 1 << 27;

fn aarch64_branch_range() -> i64 {
    branch_range_value(parse("BALD_INTERNAL_TEST_AARCH64_BRANCH_RANGE"))
}

fn branch_range_value(value: Option<i64>) -> i64 {
    value
        .filter(|range| (1..=AARCH64_BRANCH_RANGE).contains(range))
        .unwrap_or(AARCH64_BRANCH_RANGE)
}

/// ld64's reproducible debug-map timestamps; only the exact value `0` opts out.
pub fn macho_zero_ar_date() -> bool {
    std::env::var_os("ZERO_AR_DATE").is_none_or(|value| value != "0")
}

/// Whether a PE relink may re-place changed objects. Tests set
/// `BALD_INTERNAL_TEST_PE_REPLACE=0` to prove the in-place patch alone.
pub fn pe_replace() -> bool {
    std::env::var_os("BALD_INTERNAL_TEST_PE_REPLACE").is_none_or(|value| value != "0")
}

/// Whether a patch commit aborts just before its final cache marker. Tests
/// set `BALD_INTERNAL_TEST_COMMIT_CRASH=1` to prove such a crash fails closed.
pub fn commit_crash() -> bool {
    std::env::var_os("BALD_INTERNAL_TEST_COMMIT_CRASH").is_some_and(|value| value == "1")
}

/// The program that checks every output a test link writes, from
/// `BALD_INTERNAL_VERIFY_OUTPUT`. Test runs set it to make each link run in a
/// child process and hand its command line to the program afterwards.
pub fn verify_output() -> Option<std::ffi::OsString> {
    std::env::var_os(VERIFY_OUTPUT).filter(|program| !program.is_empty())
}

/// The variable `verify_output` reads, which the checked child must not see.
pub const VERIFY_OUTPUT: &str = "BALD_INTERNAL_VERIFY_OUTPUT";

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

    #[cfg(unix)]
    #[test]
    fn a_device_or_fifo_cache_path_disables_the_cache() {
        assert_eq!(
            cache_mode_value(Some(OsString::from("/dev/null"))),
            CacheMode::Disabled
        );
        let directory = std::env::temp_dir().join(format!("bald-env-fifo-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let fifo = directory.join("cache");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .is_ok_and(|status| status.success());
        if made {
            assert_eq!(
                cache_mode_value(Some(fifo.clone().into_os_string())),
                CacheMode::Disabled
            );
        }
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_device_or_fifo_beside_the_output_disables_the_default_cache() {
        let directory =
            std::env::temp_dir().join(format!("bald-env-default-fifo-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let output = directory.join("out");
        assert_eq!(
            default_cache_path(&output),
            Some(directory.join("out.bald-cache"))
        );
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
