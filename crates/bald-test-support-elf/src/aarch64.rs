use std::path::{Path, PathBuf};
use std::process::Command;

use crate::elf_core::output_ok;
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
    dir: tempfile::TempDir,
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
        output_ok(
            Command::new("clang")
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
                .arg(&o),
            "clang",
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

/// `elf` with the PT_LOAD holding section `name` turned into PT_NULL.
pub fn without_segment(elf: &[u8], name: &str) -> Vec<u8> {
    let u16_at = |at: usize| u16::from_le_bytes(elf[at..at + 2].try_into().unwrap()) as usize;
    let u32_at = |at: usize| u32::from_le_bytes(elf[at..at + 4].try_into().unwrap());
    let u64_at = |at: usize| u64::from_le_bytes(elf[at..at + 8].try_into().unwrap());
    let (phoff, shoff) = (u64_at(0x20) as usize, u64_at(0x28) as usize);
    let (phentsize, phnum) = (u16_at(0x36), u16_at(0x38));
    let (shentsize, shnum, shstrndx) = (u16_at(0x3a), u16_at(0x3c), u16_at(0x3e));
    let names = u64_at(shoff + shstrndx * shentsize + 0x18) as usize;
    let offset = (0..shnum)
        .map(|i| shoff + i * shentsize)
        .find(|&sh| {
            let at = names + u32_at(sh) as usize;
            elf[at..].split(|&b| b == 0).next() == Some(name.as_bytes())
        })
        .map(|sh| u64_at(sh + 0x18))
        .unwrap_or_else(|| panic!("no {name}"));
    let mut out = elf.to_vec();
    let ph = (0..phnum)
        .map(|i| phoff + i * phentsize)
        .find(|&ph| u32_at(ph) == 1 && u64_at(ph + 8) == offset)
        .unwrap_or_else(|| panic!("no segment for {name}"));
    out[ph..ph + 4].copy_from_slice(&0u32.to_le_bytes());
    out
}
