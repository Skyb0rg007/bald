#![cfg(target_os = "linux")]
//! A scratch directory for links whose paths hold native bytes that are not
//! UTF-8, beside U+FFFD decoys that spell their lossy form.

use bald_test_support_base::bald_as;
use bald_test_support_lld::{Flavor, reference_lld};
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

pub(crate) struct NativeLinks {
    dir: tempfile::TempDir,
}

impl NativeLinks {
    pub(crate) fn new() -> Self {
        Self { dir: tempfile::tempdir().unwrap() }
    }

    pub(crate) fn root(&self) -> &Path {
        self.dir.path()
    }

    /// The root joined with the native bytes `name`.
    pub(crate) fn native(&self, name: &[u8]) -> PathBuf {
        self.root().join(OsStr::from_bytes(name))
    }

    /// `program` run in the root with `BALD_CACHE=0`.
    pub(crate) fn command(&self, program: impl AsRef<OsStr>) -> Command {
        let mut command = Command::new(program);
        command.current_dir(self.root()).env("BALD_CACHE", "0");
        command
    }

    /// bald under `flavor`'s personality with `--threads=1`, or the
    /// reference LLD of `flavor`.
    pub(crate) fn linker(&self, flavor: Flavor, reference: bool) -> Command {
        let mut command = if reference {
            reference_lld(flavor)
        } else {
            let mut command = Command::new(bald_as(self.root(), flavor.name()));
            command.arg("--threads=1");
            command
        };
        command.current_dir(self.root()).env("BALD_CACHE", "0");
        command
    }

    /// Assemble `source` for `target` with clang `flags` into `name`.
    pub(crate) fn obj(&self, name: &[u8], source: &[u8], target: &str, flags: &[&str]) -> PathBuf {
        let path = self.native(name);
        let asm = path.with_extension("s");
        std::fs::write(&asm, source).unwrap();
        ok(self
            .command("clang")
            .arg(format!("--target={target}"))
            .arg("-c")
            .args(flags)
            .arg(&asm)
            .arg("-o")
            .arg(&path));
        path
    }

    /// Write the C `source` to `name` and compile it for `target` into `object`.
    pub(crate) fn cc(&self, name: &str, source: &str, target: &str, flags: &[&str], object: &Path) {
        std::fs::write(self.root().join(name), source).unwrap();
        ok(self.command("clang").arg(format!("--target={target}")).args(flags).args(["-c", name, "-o"]).arg(object));
    }

    pub(crate) fn llvm_ar(&self, flags: &str, archive: &Path, members: &[&Path]) {
        ok(self.command("llvm-ar").arg(flags).arg(archive).args(members));
    }
}

/// The output of `command`, which must succeed.
pub(crate) fn ok(command: &mut Command) -> Output {
    let output = command.output().unwrap_or_else(|error| panic!("{command:?}: {error}"));
    assert!(output.status.success(), "{command:?}:\n{}", String::from_utf8_lossy(&output.stderr));
    output
}

pub(crate) fn bytes(path: &Path) -> &[u8] {
    path.as_os_str().as_bytes()
}

/// The native string of `parts` joined.
pub(crate) fn joined(parts: &[&[u8]]) -> OsString {
    OsString::from_vec(parts.concat())
}

pub(crate) fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|window| window == needle)
}

pub(crate) fn read(path: &Path) -> Vec<u8> {
    std::fs::read(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}
