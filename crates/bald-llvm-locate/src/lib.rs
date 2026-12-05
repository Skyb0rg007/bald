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

pub mod compatibility;

/// One LLVM installation: a prefix holding `bin` and `lib`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Install {
    major: u32,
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
    let root = file.parent()?.parent()?;
    // A prefix several releases share (Fedora's `/usr/lib64/LLVMgold.so`
    // beside `/usr/lib/clang/18` and `/usr/lib/clang/19`) does not say
    // which one the file is: the libLLVM it links does.
    let mut majors: Vec<u32> = resource_releases(root).iter().filter_map(|name| leading_major(name)).collect();
    majors.sort_unstable();
    majors.dedup();
    if majors.len() > 1
        && let Some(major) = linked_llvm_major(&file)
    {
        return Some(major);
    }
    // A store-style prefix (`/nix/store/<hash>-llvm-23.1.5-lib`) names no
    // release, but the libLLVM the plugin links does.
    major_of(root).or_else(|| linked_llvm_major(&file))
}

/// The LLVM major of the installation at `root`: from the clang resource
/// directory every release installs (`lib/clang/18`; `lib/clang/14.0.6`
/// before LLVM 16), else the prefix's name (`llvm-18`, `llvm18`, `llvm@18`,
/// or Homebrew's Cellar `19.1.7`). Xcode's and the Command Line Tools'
/// resource directory carries Apple clang's version instead, which
/// [`apple_clang_llvm_major`] maps to the LLVM release it is based on.
pub(crate) fn major_of(root: &Path) -> Option<u32> {
    let releases = resource_releases(root);
    if let Some(newest) = releases.iter().max_by_key(|name| version_triple(name)) {
        return if apple_toolchain(root) { apple_clang_llvm_major(newest) } else { leading_major(newest) };
    }
    let real = root.canonicalize().ok()?;
    major_from_name(real.file_name()?.to_str()?)
}

/// The release-named entries of `root`'s clang resource directory.
fn resource_releases(root: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(root.join("lib").join("clang")) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| leading_major(name).is_some())
        .collect()
}

/// `17.0.6` as numbers, missing parts 0.
fn version_triple(text: &str) -> [u32; 3] {
    let mut parts = text.split('.').map(|part| part.parse().unwrap_or(0));
    std::array::from_fn(|_| parts.next().unwrap_or(0))
}

/// Whether `root` is Xcode's default toolchain or the Command Line Tools,
/// whose clang is Apple clang (a Swift.org `.xctoolchain` numbers its
/// clang as LLVM does).
fn apple_toolchain(root: &Path) -> bool {
    root.components().any(|component| {
        matches!(component.as_os_str().to_str(), Some("XcodeDefault.xctoolchain" | "CommandLineTools"))
    })
}

/// The LLVM major that Apple clang `version` (`17.0.0`, as its resource
/// directory or `clang --version`'s "Apple clang version 17.0.0" names it)
/// is based on. Apple numbers its clang by Xcode release, not by LLVM's:
/// Apple clang 17 (Xcode 16.3 to 26) is LLVM 19.
///
/// From the "Toolchain versions" table of Wikipedia's Xcode article
/// (<https://en.wikipedia.org/wiki/Xcode#Toolchain_versions>), which lists
/// each Xcode's Apple clang and the LLVM it corresponds to. A release past
/// the table gets the newest LLVM the table knows and one before it a lower
/// bound: an LLVM too old only sends bitcode to another installation,
/// while one too new would hand libLTO bitcode it cannot read.
pub(crate) fn apple_clang_llvm_major(version: &str) -> Option<u32> {
    let [major, minor, patch] = version_triple(version);
    let at_least = |m, p| (minor, patch) >= (m, p);
    Some(match major {
        0 => return None,
        18.. => 19,
        17 => 19,
        16 => 17,
        15 => 16,
        14 if at_least(0, 3) => 15,
        14 => 14,
        13 if at_least(1, 6) => 13,
        13 => 12,
        12 if at_least(0, 5) => 11,
        12 => 10,
        11 if at_least(0, 3) => 9,
        11 => 8,
        // Apple clang 10.0.1 is LLVM 7, 9.1 is LLVM 5.
        older => older.saturating_sub(4).max(1),
    })
}

/// The LLVM major of the shared libLLVM that `file` (a plugin or libLTO)
/// links, named in its dynamic string table: `libLLVM.so.19.1`, as LLVM 18
/// and later name it, or `libLLVM-17.so`. `None` for a static build.
fn linked_llvm_major(file: &Path) -> Option<u32> {
    let bytes = std::fs::read(file).ok()?;
    let mut found = None;
    for pattern in [b"libLLVM.so.".as_slice(), b"libLLVM-"] {
        let mut rest = bytes.as_slice();
        while let Some(at) = rest.windows(pattern.len()).position(|window| window == pattern) {
            rest = &rest[at + pattern.len()..];
            let digits = rest.iter().take_while(|b| b.is_ascii_digit()).count();
            let major = std::str::from_utf8(&rest[..digits]).ok()?.parse().ok();
            if major.is_some() && rest.get(digits) == Some(&b'.') {
                if found.is_some_and(|found| Some(found) != major) {
                    return None;
                }
                found = major;
            }
        }
    }
    found
}

/// `llvm-18`, `llvm18`, `llvm@18` and a bare `19.1.7`; `None` for `llvm`.
fn major_from_name(name: &str) -> Option<u32> {
    let name = name.to_ascii_lowercase();
    let rest = name.strip_prefix("llvm").map_or(name.as_str(), |rest| rest.trim_start_matches(['-', '@']));
    leading_major(rest)
}

fn leading_major(text: &str) -> Option<u32> {
    let digits = text.bytes().take_while(u8::is_ascii_digit).count();
    let rest = &text[digits..];
    (digits > 0 && (rest.is_empty() || rest.starts_with('.'))).then(|| text[..digits].parse().ok()).flatten()
}

/// The directories whose `llvm`, `llvm-<major>`, `llvm<major>` or
/// `llvm@<major>` entries are installations.
pub fn standard_containers() -> Vec<PathBuf> {
    let mut containers: Vec<PathBuf> =
        ["/usr/lib", "/usr/lib64", "/opt/homebrew/opt", "/usr/local/opt"].iter().map(PathBuf::from).collect();
    if cfg!(windows) {
        for variable in [bald_env::Var::ProgramW6432, bald_env::Var::ProgramFiles, bald_env::Var::ProgramFilesX86] {
            containers.extend(bald_env::get(variable).map(PathBuf::from));
        }
    }
    containers
}

/// The installations of LLVM `major` or newer, nearest release first, so an
/// exact match wins over any newer one. Searches `paths` (a `PATH` value)
/// for `clang` and `clang-<major>`, then `containers`.
pub(crate) fn installs_in(major: u32, paths: &OsStr, containers: &[PathBuf]) -> Vec<Install> {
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
            found.push(Install { major: found_major, root });
        }
    }
    // A stable sort keeps search order among installations of one release.
    found.sort_by_key(|install| install.major);
    found
}

/// [`installs_in`] the standard places and the process's `PATH`.
pub fn installs(major: u32) -> Vec<Install> {
    installs_in(major, &bald_env::get(bald_env::Var::Path).unwrap_or_default(), &standard_containers())
}

/// The first of `files` (relative to an installation's prefix, such as
/// `lib/LLVMgold.so`) in the nearest installation of LLVM `major` or newer
/// that has one.
fn find(major: u32, files: &[&str]) -> Option<Found> {
    find_in_at_least(&installs(major), files, major)
}

pub fn find_in(installs: &[Install], files: &[&str]) -> Option<Found> {
    find_in_at_least(installs, files, 0)
}

fn find_in_at_least(installs: &[Install], files: &[&str], minimum: u32) -> Option<Found> {
    installs.iter().find_map(|install| {
        files.iter().find_map(|file| {
            let path = install.root.join(file);
            // Debian's and Ubuntu's runtime packages (`llvm-18-linker-tools`)
            // ship only the versioned `libLTO.so.18.1` (`.so.17` before LLVM
            // 18); the bare name is a symlink in the `-dev` package.
            let versioned = file.ends_with(".so").then(|| {
                let major = install.major;
                [format!("{file}.{major}.1"), format!("{file}.{major}")]
            });
            std::iter::once(path).chain(versioned.into_iter().flatten().map(|file| install.root.join(file))).find_map(
                |path| {
                    if !path.is_file() {
                        return None;
                    }
                    // A shared prefix can advertise several SDKs while this
                    // artifact is a symlink into an older release.
                    let major = major_of_file(&path).unwrap_or(install.major);
                    (major >= minimum).then_some(Found { major, path })
                },
            )
        })
    })
}

#[cfg(test)]
mod tests {
    use super::{apple_clang_llvm_major, major_from_name, major_of, major_of_file};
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

    #[test]
    fn apple_clang_versions_map_to_the_llvm_they_are_based_on() {
        for (apple, llvm) in [
            ("17.0.0", Some(19)),
            ("16.0.0", Some(17)),
            ("15.0.0", Some(16)),
            ("14.0.3", Some(15)),
            ("14.0.0", Some(14)),
            ("13.1.6", Some(13)),
            ("13.0.0", Some(12)),
            ("12.0.5", Some(11)),
            ("12.0.0", Some(10)),
            ("11.0.3", Some(9)),
            ("11.0.0", Some(8)),
            ("10.0.1", Some(6)),
            ("21", Some(19)),
            ("", None),
        ] {
            assert_eq!(apple_clang_llvm_major(apple), llvm, "{apple}");
        }
    }

    /// Xcode's and the Command Line Tools' `lib/clang/17` is Apple clang
    /// 17, LLVM 19; a Swift.org toolchain's and any other prefix's is LLVM's.
    #[test]
    fn an_apple_toolchain_resource_directory_is_apple_clangs_version() {
        let t = tempfile::tempdir().unwrap();
        for (root, resource, major) in [
            ("Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr", "17", 19),
            ("Library/Developer/CommandLineTools/usr", "16", 17),
            ("Library/Developer/CommandLineTools/usr", "14.0.3", 15),
            ("Library/Developer/Toolchains/swift-6.0.xctoolchain/usr", "17", 17),
            ("opt/homebrew/opt/llvm", "19", 19),
        ] {
            let root = t.path().join(resource).join(root);
            install(&root, Some(resource), &["lib/libLTO.dylib"]);
            assert_eq!(major_of(&root), Some(major), "{}", root.display());
            assert_eq!(major_of_file(&root.join("lib/libLTO.dylib")), Some(major));
        }
    }

    /// Where one prefix holds several releases' resource directories, the
    /// libLLVM a plugin links says which it is.
    #[test]
    fn a_shared_prefix_is_told_by_the_libllvm_its_file_links() {
        let t = tempfile::tempdir().unwrap();
        let usr = t.path().join("usr");
        install(&usr, Some("18"), &[]);
        std::fs::create_dir_all(usr.join("lib/clang/19")).unwrap();
        std::fs::create_dir_all(usr.join("lib64")).unwrap();
        let plugin = usr.join("lib64/LLVMgold.so");
        std::fs::write(&plugin, b"\x7fELF\0libc.so.6\0libLLVM.so.18.1\0").unwrap();
        assert_eq!(major_of_file(&plugin), Some(18));
        std::fs::write(&plugin, b"\x7fELF\0libLLVM-17.so\0").unwrap();
        assert_eq!(major_of_file(&plugin), Some(17));
        let dll = usr.join("bin/libLTO.dll");
        std::fs::write(&dll, b"MZ\0libLLVM-18.dll\0").unwrap();
        assert_eq!(major_of_file(&dll), Some(18));
        // A static build names no libLLVM: the newest resource directory.
        std::fs::write(&plugin, b"\x7fELF\0libc.so.6\0").unwrap();
        assert_eq!(major_of_file(&plugin), Some(19));
    }

    /// A store-style prefix names no release; the libLLVM the plugin links
    /// does, and a static plugin stays unknown.
    #[test]
    fn a_prefix_naming_no_release_is_told_by_the_libllvm_its_file_links() {
        let t = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(t.path().join("0abc-llvm-23.1.5-lib/lib")).unwrap();
        let plugin = t.path().join("0abc-llvm-23.1.5-lib/lib/LLVMgold.so");
        std::fs::write(&plugin, b"\x7fELF\0libLLVM.so.23.1\0").unwrap();
        assert_eq!(major_of_file(&plugin), Some(23));
        std::fs::write(&plugin, b"\x7fELF\0").unwrap();
        assert_eq!(major_of_file(&plugin), None);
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
            Some(Found { major: 23, path: opt.canonicalize().unwrap().join("lib/LLVMgold.so") })
        );
        let found = installs_in(24, bin.as_os_str(), std::slice::from_ref(&lib));
        assert_eq!(find_in(&found, &["lib/LLVMgold.so"]).unwrap().major, 25);
        // A runtime-only install has just the versioned shared library.
        std::fs::write(lib.join("llvm-24/lib/libLTO.so.24.1"), b"").unwrap();
        assert_eq!(
            find_in(&found, &["lib/libLTO.so"]).map(|found| found.path),
            Some(lib.join("llvm-24").canonicalize().unwrap().join("lib/libLTO.so.24.1"))
        );
    }
}

#[cfg(all(test, unix))]
mod fallback_artifacts {
    use super::{Found, Install, find_in, find_in_at_least};
    use std::path::Path;
    fn artifact(root: &Path, resource: Option<&str>, name: &str) {
        std::fs::create_dir_all(root.join("lib")).unwrap();
        if let Some(resource) = resource {
            std::fs::create_dir_all(root.join("lib/clang").join(resource)).unwrap();
        }
        std::fs::write(root.join(name), []).unwrap();
    }
    #[test]
    fn fallback_skips_an_older_artifact_below_a_shared_newer_prefix() {
        for name in ["lib/LLVMgold.so", "lib/libLTO.so"] {
            let t = tempfile::tempdir().unwrap();
            let (old, shared, newer) = (t.path().join("old"), t.path().join("shared"), t.path().join("newer"));
            artifact(&old, Some("19"), name);
            artifact(&newer, Some("22"), name);
            std::fs::create_dir_all(shared.join("lib/clang/22")).unwrap();
            std::os::unix::fs::symlink(old.join(name), shared.join(name)).unwrap();
            let first = Install { major: 22, root: shared.clone() };
            assert_eq!(
                find_in(std::slice::from_ref(&first), &[name]),
                Some(Found { major: 19, path: shared.join(name) })
            );
            assert_eq!(find_in_at_least(std::slice::from_ref(&first), &[name], 22), None);
            assert_eq!(
                find_in_at_least(&[first, Install { major: 22, root: newer.clone() }], &[name], 22),
                Some(Found { major: 22, path: newer.join(name) })
            );
        }
    }
    #[test]
    fn fallback_uses_the_required_floor_instead_of_the_prefix_advertisement() {
        let t = tempfile::tempdir().unwrap();
        let old = t.path().join("old");
        let shared = t.path().join("shared");
        artifact(&old, Some("21"), "lib/libLTO.so");
        std::fs::create_dir_all(shared.join("lib/clang/23")).unwrap();
        std::os::unix::fs::symlink(old.join("lib/libLTO.so"), shared.join("lib/libLTO.so")).unwrap();
        assert_eq!(
            find_in_at_least(&[Install { major: 23, root: shared.clone() }], &["lib/libLTO.so"], 20),
            Some(Found { major: 21, path: shared.join("lib/libLTO.so") })
        );
    }
    #[test]
    fn fallback_preserves_unknown_artifact_versions() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("unknown");
        artifact(&root, None, "lib/libLTO.so");
        assert_eq!(
            find_in_at_least(&[Install { major: 22, root: root.clone() }], &["lib/libLTO.so"], 22),
            Some(Found { major: 22, path: root.join("lib/libLTO.so") })
        );
    }
}
