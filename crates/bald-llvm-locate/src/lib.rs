//! Installed LLVM releases, found where their packages put them.
//!
//! LLVM reads bitcode from its own and older releases only. When a link's
//! bitcode comes from a newer LLVM than the backend bald would use by
//! default, these find an installation of that release or a newer one: the
//! `clang` and `clang-<major>` on `PATH` (through their symlinks), Debian's
//! and apt.llvm.org's `/usr/lib/llvm-<major>`, Fedora's
//! `/usr/lib64/llvm<major>`, Homebrew's `llvm` and `llvm@<major>`, and the
//! LLVM installer's `%ProgramFiles%\LLVM` on Windows.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

/// One LLVM installation: a prefix holding `bin` and `lib`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Install {
    pub major: u32,
    pub root: PathBuf,
}

/// A file of an installation, found for bitcode that needs a given release.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    pub major: u32,
    pub path: PathBuf,
}

/// The LLVM major of the installation holding `file` in its `lib` or `bin`
/// directory (`/usr/lib/llvm-18/lib/LLVMgold.so`), or `None` when nothing
/// says which release it is.
pub fn major_of_file(file: &Path) -> Option<u32> {
    // Through symlinks: `/lib/LLVMgold.so` may be llvm-18's.
    let file = file.canonicalize().ok()?;
    major_of(file.parent()?.parent()?)
}

/// The LLVM major of the installation at `root`: from the clang resource
/// directory every release installs (`lib/clang/18`; `lib/clang/14.0.6`
/// before LLVM 16), else the prefix's name (`llvm-18`, `llvm18`, `llvm@18`,
/// or Homebrew's Cellar `19.1.7`).
pub fn major_of(root: &Path) -> Option<u32> {
    let resource = std::fs::read_dir(root.join("lib").join("clang")).ok();
    if let Some(major) = resource.and_then(|entries| {
        entries
            .flatten()
            .filter_map(|entry| leading_major(entry.file_name().to_str()?))
            .max()
    }) {
        return Some(major);
    }
    let real = root.canonicalize().ok()?;
    major_from_name(real.file_name()?.to_str()?)
}

/// `llvm-18`, `llvm18`, `llvm@18` and a bare `19.1.7`; `None` for `llvm`.
fn major_from_name(name: &str) -> Option<u32> {
    let name = name.to_ascii_lowercase();
    let rest = name
        .strip_prefix("llvm")
        .map_or(name.as_str(), |rest| rest.trim_start_matches(['-', '@']));
    leading_major(rest)
}

fn leading_major(text: &str) -> Option<u32> {
    let digits = text.bytes().take_while(u8::is_ascii_digit).count();
    let rest = &text[digits..];
    (digits > 0 && (rest.is_empty() || rest.starts_with('.')))
        .then(|| text[..digits].parse().ok())
        .flatten()
}

/// The directories whose `llvm`, `llvm-<major>`, `llvm<major>` or
/// `llvm@<major>` entries are installations.
pub fn standard_containers() -> Vec<PathBuf> {
    let mut containers: Vec<PathBuf> = [
        "/usr/lib",
        "/usr/lib64",
        "/opt/homebrew/opt",
        "/usr/local/opt",
    ]
    .iter()
    .map(PathBuf::from)
    .collect();
    if cfg!(windows) {
        for variable in ["ProgramW6432", "ProgramFiles", "ProgramFiles(x86)"] {
            containers.extend(std::env::var_os(variable).map(PathBuf::from));
        }
    }
    containers
}

/// The installations of LLVM `major` or newer, nearest release first, so an
/// exact match wins over any newer one. Searches `paths` (a `PATH` value)
/// for `clang` and `clang-<major>`, then `containers`.
pub fn installs_in(major: u32, paths: &OsStr, containers: &[PathBuf]) -> Vec<Install> {
    let mut candidates: Vec<(PathBuf, Option<u32>)> = Vec::new();
    for dir in std::env::split_paths(paths) {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let stem = name.strip_suffix(".exe").unwrap_or(name);
            let named = match stem.strip_prefix("clang") {
                Some("") => None,
                Some(rest) => match rest.strip_prefix('-').and_then(leading_major) {
                    Some(major) if rest[1..].bytes().all(|b| b.is_ascii_digit()) => Some(major),
                    _ => continue,
                },
                None => continue,
            };
            let Ok(real) = entry.path().canonicalize() else {
                continue;
            };
            if let Some(root) = real.parent().and_then(Path::parent) {
                candidates.push((root.to_owned(), named));
            }
        }
    }
    for container in containers {
        let Ok(entries) = std::fs::read_dir(container) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let lower = name.to_ascii_lowercase();
            if lower == "llvm" || (lower.starts_with("llvm") && major_from_name(name).is_some()) {
                candidates.push((entry.path(), major_from_name(name)));
            }
        }
    }
    let mut found: Vec<Install> = Vec::new();
    for (root, named) in candidates {
        let Ok(root) = root.canonicalize() else {
            continue;
        };
        if found.iter().any(|install| install.root == root) {
            continue;
        }
        if let Some(found_major) = major_of(&root).or(named)
            && found_major >= major
        {
            found.push(Install {
                major: found_major,
                root,
            });
        }
    }
    // A stable sort keeps search order among installations of one release.
    found.sort_by_key(|install| install.major);
    found
}

/// [`installs_in`] the standard places and the process's `PATH`.
pub fn installs(major: u32) -> Vec<Install> {
    installs_in(
        major,
        &std::env::var_os("PATH").unwrap_or_default(),
        &standard_containers(),
    )
}

/// The first of `files` (relative to an installation's prefix, such as
/// `lib/LLVMgold.so`) in the nearest installation of LLVM `major` or newer
/// that has one.
pub fn find(major: u32, files: &[&str]) -> Option<Found> {
    find_in(&installs(major), files)
}

pub fn find_in(installs: &[Install], files: &[&str]) -> Option<Found> {
    installs.iter().find_map(|install| {
        files.iter().find_map(|file| {
            let path = install.root.join(file);
            path.is_file().then_some(Found {
                major: install.major,
                path,
            })
        })
    })
}

#[cfg(test)]
mod tests {
    use super::{major_from_name, major_of};
    use std::path::Path;

    fn install(root: &Path, resource: Option<&str>, files: &[&str]) {
        std::fs::create_dir_all(root.join("bin")).unwrap();
        std::fs::create_dir_all(root.join("lib")).unwrap();
        if let Some(resource) = resource {
            std::fs::create_dir_all(root.join("lib/clang").join(resource)).unwrap();
        }
        for file in files {
            std::fs::write(root.join(file), b"").unwrap();
        }
    }

    #[test]
    fn names_and_resource_directories_give_the_release() {
        assert_eq!(major_from_name("llvm-18"), Some(18));
        assert_eq!(major_from_name("llvm18"), Some(18));
        assert_eq!(major_from_name("llvm@19"), Some(19));
        assert_eq!(major_from_name("19.1.7"), Some(19));
        assert_eq!(major_from_name("llvm"), None);
        assert_eq!(major_from_name("llvm-config"), None);
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("llvm");
        install(&root, Some("14.0.6"), &[]);
        assert_eq!(major_of(&root), Some(14));
    }

    #[cfg(unix)]
    #[test]
    fn finds_the_nearest_release_with_the_file_on_path_and_in_containers() {
        use super::{Found, find_in, installs_in};
        let t = tempfile::tempdir().unwrap();
        let lib = t.path().join("usr-lib");
        install(&lib.join("llvm-18"), Some("18"), &["lib/LLVMgold.so"]);
        install(&lib.join("llvm-25"), Some("25"), &["lib/LLVMgold.so"]);
        // Only reachable through a clang-23 on PATH, by its symlink.
        let opt = t.path().join("opt/llvm-23");
        install(&opt, Some("23"), &["bin/clang", "lib/LLVMgold.so"]);
        // A newer release without the file is passed over.
        install(&lib.join("llvm-24"), Some("24"), &[]);
        let bin = t.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        std::os::unix::fs::symlink(opt.join("bin/clang"), bin.join("clang-23")).unwrap();
        std::os::unix::fs::symlink(opt.join("bin/clang"), bin.join("clang-format")).unwrap();
        let found = installs_in(23, bin.as_os_str(), std::slice::from_ref(&lib));
        let majors: Vec<_> = found.iter().map(|install| install.major).collect();
        assert_eq!(majors, [23, 24, 25]);
        assert_eq!(
            find_in(&found, &["lib/LLVMgold.so"]),
            Some(Found {
                major: 23,
                path: opt.canonicalize().unwrap().join("lib/LLVMgold.so"),
            })
        );
        let found = installs_in(24, bin.as_os_str(), &[lib]);
        assert_eq!(find_in(&found, &["lib/LLVMgold.so"]).unwrap().major, 25);
    }
}
