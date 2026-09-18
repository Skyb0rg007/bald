use std::path::{Path, PathBuf};
use std::process::Command;

use crate::elf_tools::readelf;

pub fn tools() -> bool {
    // `.output().is_ok()` only says the process SPAWNED; readelf is checked
    // through the picker so a host with neither binutils nor llvm-readelf
    // skips visibly instead of panicking on NotFound mid-test.
    Command::new("clang").arg("--version").output().is_ok()
        && Command::new("llvm-objdump")
            .arg("--version")
            .output()
            .is_ok()
        && Command::new("llvm-nm").arg("--version").output().is_ok()
        && Command::new(readelf()).arg("--version").output().is_ok()
}

pub struct A {
    pub dir: tempfile::TempDir,
}
impl Default for A {
    fn default() -> Self {
        Self::new()
    }
}
impl A {
    pub fn new() -> Self {
        A {
            dir: tempfile::tempdir().unwrap(),
        }
    }
    pub fn path(&self, n: &str) -> PathBuf {
        self.dir.path().join(n)
    }
    pub fn cc(&self, name: &str, src: &str) -> PathBuf {
        let s = self.path(name);
        std::fs::write(&s, src).unwrap();
        let o = s.with_extension("o");
        let out = Command::new("clang")
            .args([
                "-target",
                "aarch64-linux-gnu",
                "-O1",
                "-fno-pic",
                "-ffreestanding",
                "-fno-asynchronous-unwind-tables",
                "-c",
            ])
            .arg(&s)
            .arg("-o")
            .arg(&o)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "clang: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        o
    }
    pub fn link_bald(
        &self,
        out: &str,
        entry: &str,
        objs: &[&Path],
    ) -> (PathBuf, std::process::Output) {
        let exe = self.path(out);
        let o = Command::new(crate::bald_executable())
            .args(["--no-fork", "-o"])
            .arg(&exe)
            .args(["-e", entry])
            .args(objs)
            .output()
            .unwrap();
        (exe, o)
    }
}

/// Disassembly of one function (label to the next blank line).
pub fn objdump(exe: &Path, sym: &str) -> String {
    let out = Command::new("llvm-objdump")
        .arg("-d")
        .arg(exe)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let Some(start) = text.find(&format!("<{sym}>:")) else {
        return String::new();
    };
    let rest = &text[start..];
    rest[..rest.find("\n\n").unwrap_or(rest.len())].to_string()
}
