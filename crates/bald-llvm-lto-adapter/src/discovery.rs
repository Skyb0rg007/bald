//! Shared PATH search; drivers supply filesystem/cache probes and precedence.
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

pub struct Library {
    pub path: PathBuf,
    /// Launcher whose real location supplied the library, for dependency tracking.
    pub clang: Option<PathBuf>,
    /// The library's LLVM release, when known.
    pub major: Option<u32>,
}

/// The newest LLVM release that wrote any of `bitcode`: the oldest libLTO
/// that can read it all. One block at the start of each file says.
pub fn producer<'a>(bitcode: impl IntoIterator<Item = &'a [u8]>) -> Option<u32> {
    bitcode
        .into_iter()
        .filter_map(bald_llvm_irsymtab::producer_major)
        .max()
}

/// Why libLTO of `runtime` (`LLVM version 18.1.3`) cannot read `bitcode`,
/// when a newer LLVM wrote it: for the error of a link whose libLTO was
/// named, or chosen for its first bitcode file.
pub fn too_new(runtime: &str, bitcode: &[u8]) -> Option<String> {
    let reader = crate::adapter::llvm_major(runtime)?;
    let producer = bald_llvm_irsymtab::producer_major(bitcode)?;
    (producer > reader).then(|| {
        format!(
            "LLVM {producer} wrote this bitcode, which libLTO from LLVM {reader} cannot read; \
             pass --lto-library with libLTO from LLVM {producer} or newer"
        )
    })
}

/// Prefer the SDK selected during the source build, then search PATH. Explicit
/// CLI libraries and packaged backends are handled before calling this.
///
/// LLVM reads bitcode only from its own release or an older one: when the
/// bitcode's `producer` is newer than either library, take libLTO from the
/// nearest installed LLVM at least as new instead, and failing that, say
/// what to install.
pub fn find_default(
    paths: &OsStr,
    direct_names: &[&str],
    mut is_file: impl FnMut(&Path) -> bool,
    resolve_clang: impl FnMut(&Path) -> Option<PathBuf>,
    producer: Option<u32>,
) -> anyhow::Result<Option<Library>> {
    let reads = |major: Option<u32>| producer.is_none_or(|p| major.is_none_or(|m| m >= p));
    // Probe even a missing SDK through the driver's recorder so installing or
    // removing it cannot leave an incremental link using stale discovery.
    let path = bald_lto_built::builtin::library_path();
    let mut older = None;
    if is_file(&path) {
        let major = bald_lto_built::builtin::library_major();
        if reads(major) {
            return Ok(Some(Library {
                path,
                clang: None,
                major,
            }));
        }
        older = Some((major, path));
    }
    if let Some(found) = find(paths, direct_names, &mut is_file, resolve_clang) {
        let major = bald_llvm_locate::major_of_file(&found.path);
        if reads(major) {
            return Ok(Some(Library { major, ..found }));
        }
        older.get_or_insert((major, found.path));
    }
    let Some(producer) = producer else {
        return Ok(None);
    };
    let names = ["lib/libLTO.so", "lib/libLTO.dylib", "bin/LTO.dll"];
    if let Some(newer) = bald_llvm_locate::find(producer, &names) {
        if is_file(&newer.path) {
            return Ok(Some(Library {
                path: newer.path,
                clang: None,
                major: Some(newer.major),
            }));
        }
    }
    let found = match older {
        Some((Some(major), path)) => format!("only LLVM {major}'s {} was found", path.display()),
        _ => "none was found".to_owned(),
    };
    anyhow::bail!(
        "LLVM {producer} wrote this bitcode, which needs libLTO from LLVM {producer} or newer, \
         but {found}; install LLVM {producer} (on Debian and Ubuntu, llvm-{producer} from \
         apt.llvm.org, which puts it in /usr/lib/llvm-{producer}), put its clang-{producer} \
         on PATH, or pass --lto-library=PATH"
    )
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
                return Some(Library {
                    path,
                    clang: None,
                    major: None,
                });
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
                    major: None,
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
