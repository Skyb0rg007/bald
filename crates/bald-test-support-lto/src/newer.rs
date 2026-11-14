//! A newer LLVM than bald's build SDK, for tests that bald finds a matching
//! backend for that LLVM's bitcode by itself.
//!
//! `BALD_TEST_NEWER_LLVM` names the installation's prefix (the directory
//! holding `bin/clang` and `lib/LLVMgold.so`, such as `/usr/lib/llvm-23`).
//! Without it the callers skip, loudly, unless `BALD_REQUIRE_NEWER_LLVM`
//! is set.

#[cfg(unix)]
use std::{ffi::OsString, path::Path};
use std::{path::PathBuf, process::Command};

pub struct NewerLlvm {
    pub root: PathBuf,
    pub major: u32,
}

impl NewerLlvm {
    /// The installation `BALD_TEST_NEWER_LLVM` names, or `None` after saying
    /// why the test skips.
    pub fn find() -> Option<Self> {
        let Some(root) = std::env::var_os("BALD_TEST_NEWER_LLVM").map(PathBuf::from) else {
            assert!(
                std::env::var_os("BALD_REQUIRE_NEWER_LLVM").is_none(),
                "BALD_REQUIRE_NEWER_LLVM is set but BALD_TEST_NEWER_LLVM is not"
            );
            eprintln!(
                "skipping: set BALD_TEST_NEWER_LLVM to a newer LLVM's prefix \
                 (such as /usr/lib/llvm-23) to test linking its bitcode"
            );
            return None;
        };
        let output = Command::new(root.join("bin/clang"))
            .arg("-dumpversion")
            .output()
            .unwrap_or_else(|error| panic!("BALD_TEST_NEWER_LLVM: {}: {error}", root.display()));
        assert!(output.status.success(), "clang -dumpversion: {output:?}");
        let version = String::from_utf8(output.stdout).unwrap();
        let major = version.trim().split('.').next().unwrap().parse().unwrap();
        Some(Self { root, major })
    }

    pub fn tool(&self, name: &str) -> PathBuf {
        self.root.join("bin").join(format!("{name}{}", std::env::consts::EXE_SUFFIX))
    }

    /// A `PATH` that reaches this LLVM only through a `clang-<major>`
    /// symlink in `dir`, ahead of the inherited `PATH`, as a versioned
    /// package installs it beside the system's default clang.
    #[cfg(unix)]
    pub fn path_with_versioned_clang(&self, dir: &Path) -> OsString {
        std::fs::create_dir_all(dir).unwrap();
        let link = dir.join(format!("clang-{}", self.major));
        if !link.exists() {
            std::os::unix::fs::symlink(self.tool("clang"), &link).unwrap();
        }
        let inherited = std::env::var_os("PATH").unwrap_or_default();
        std::env::join_paths(std::iter::once(dir.to_owned()).chain(std::env::split_paths(&inherited))).unwrap()
    }

    /// A PATH for missing-backend probes, exposing only the current compiler's
    /// real executable. Other versioned clangs and shared-prefix launchers must
    /// not make the newer SDK discoverable through the inherited PATH.
    #[cfg(unix)]
    pub fn path_without_newer_clang(&self, dir: &Path) -> OsString {
        std::fs::create_dir_all(dir).unwrap();
        let real = Command::new("clang")
            .arg("-print-prog-name=clang")
            .output()
            .ok()
            .filter(|output| output.status.success())
            .and_then(|output| String::from_utf8(output.stdout).ok())
            .map(|path| PathBuf::from(path.trim()))
            .filter(|path| path.is_file());
        if let Some(real) = real {
            let link = dir.join("clang");
            if !link.exists() {
                std::os::unix::fs::symlink(real, link).unwrap();
            }
        }
        std::env::join_paths([dir]).unwrap()
    }

    /// Whether bald could find this LLVM without help: it is in a standard
    /// place, or the system clang is as new.
    pub fn installed_where_bald_looks(&self) -> bool {
        let packaged = std::fs::read_dir("/usr/lib").is_ok_and(|entries| {
            entries.flatten().any(|entry| {
                entry
                    .file_name()
                    .to_str()
                    .and_then(|name| name.strip_prefix("llvm-")?.parse::<u32>().ok())
                    .is_some_and(|major| major >= self.major)
            })
        });
        packaged
            || Command::new("clang")
                .arg("-dumpversion")
                .output()
                .ok()
                .and_then(|output| {
                    let version = String::from_utf8(output.stdout).ok()?;
                    version.trim().split('.').next()?.parse::<u32>().ok()
                })
                .is_some_and(|major| major >= self.major)
    }
}
