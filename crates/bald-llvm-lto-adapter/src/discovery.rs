//! Shared PATH search; drivers supply filesystem/cache probes and precedence.
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

pub struct Library {
    pub path: PathBuf,
    /// Launcher whose real location supplied the library, for dependency tracking.
    pub clang: Option<PathBuf>,
}

/// Prefer the SDK selected during the source build, then search PATH. Explicit
/// CLI libraries and packaged backends are handled before calling this.
pub fn find_default(
    paths: &OsStr,
    direct_names: &[&str],
    mut is_file: impl FnMut(&Path) -> bool,
    resolve_clang: impl FnMut(&Path) -> Option<PathBuf>,
) -> Option<Library> {
    // Probe even a missing SDK through the driver's recorder so installing or
    // removing it cannot leave an incremental link using stale discovery.
    let path = bald_lto_built::builtin::library_path();
    if is_file(&path) {
        return Some(Library { path, clang: None });
    }
    find(paths, direct_names, is_file, resolve_clang)
}

/// Search each PATH entry before moving to the next. Direct library names are
/// format policy; resolved clang locations use the established common order.
pub fn find(
    paths: &OsStr,
    direct_names: &[&str],
    mut is_file: impl FnMut(&Path) -> bool,
    mut resolve_clang: impl FnMut(&Path) -> Option<PathBuf>,
) -> Option<Library> {
    for dir in std::env::split_paths(paths) {
        for name in direct_names {
            let path = dir.join(name);
            if is_file(&path) {
                return Some(Library { path, clang: None });
            }
        }
        let clang = dir.join(if cfg!(windows) { "clang.exe" } else { "clang" });
        let Some(real) = resolve_clang(&clang) else {
            continue;
        };
        let Some(bin) = real.parent() else { continue };
        for name in ["LTO.dll", "../lib/libLTO.so", "../lib/libLTO.dylib"] {
            let path = bin.join(name);
            if is_file(&path) {
                return Some(Library {
                    path,
                    clang: Some(clang),
                });
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn preserves_directory_precedence_and_launcher_dependency() {
        let paths = std::env::join_paths(["first", "second"]).unwrap();
        let expected = PathBuf::from("version/bin/../lib/libLTO.so");
        let found = find(
            &paths,
            &["direct"],
            |p| p == expected || p == Path::new("second/direct"),
            |p| {
                (p.parent() == Some(Path::new("first"))).then(|| PathBuf::from("version/bin/clang"))
            },
        )
        .unwrap();
        assert_eq!(found.path, expected);
        assert_eq!(found.clang.unwrap().parent(), Some(Path::new("first")));
        let found = find(
            &paths,
            &["direct"],
            |p| p == Path::new("first/direct"),
            |_| panic!("direct library must avoid probing clang"),
        )
        .unwrap();
        assert_eq!(found.path, Path::new("first/direct"));
        assert!(found.clang.is_none());
    }
    #[test]
    fn preserves_probe_order_and_missing_results() {
        let paths = std::env::join_paths(["bin"]).unwrap();
        let mut probes = Vec::new();
        assert!(find(
            &paths,
            &["one", "two"],
            |p| {
                probes.push(p.to_owned());
                false
            },
            |_| None
        )
        .is_none());
        assert_eq!(probes, [PathBuf::from("bin/one"), PathBuf::from("bin/two")]);
    }
}
