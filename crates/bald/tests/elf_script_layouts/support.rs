//! Helpers shared by this binary's modules.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_base::elf_core::{TestDir, output_ok};
use bald_test_support_base::elf_tools::available;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::Output;

pub(crate) fn bald(t: &TestDir, args: &[&str]) -> Output {
    let linker = bald_test_support_base::bald_as(t.dir.path(), "ld");
    Command::new(&linker).env("BALD_CACHE", "0").current_dir(t.dir.path()).args(args).output().expect("run bald")
}

pub(crate) fn bald_as(t: &TestDir, name: &str) -> PathBuf {
    let dir = t.path("bald-bin");
    std::fs::create_dir_all(&dir).unwrap();
    bald_test_support_base::bald_as(&dir, name)
}

/// A directory holding `ld` (GNU personality) and `ld.lld` symlinks to
/// bald, for `gcc -B<dir>` (and `-fuse-ld=lld`).
pub(crate) fn bald_bin(dir: &Path) -> PathBuf {
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    for name in ["ld", "ld.lld"] {
        bald_test_support_base::bald_as(&bin, name);
    }
    bin
}

/// `dir/bin/ld.lld`, a symlink to bald (selects the ld.lld personality).
pub(crate) fn bald_lld(dir: &Path) -> PathBuf {
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    bald_test_support_base::bald_as(&bin, "ld.lld")
}

/// Compile `source` (named `name`) with clang for `target`.
pub(crate) fn clang(t: &TestDir, target: &str, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let src = t.path(name);
    std::fs::write(&src, source).unwrap();
    let obj = src.with_extension("o");
    output_ok(
        Command::new("clang").arg(format!("--target={target}")).args(flags).arg("-c").arg(&src).arg("-o").arg(&obj),
        "clang",
    );
    obj
}

pub(crate) fn driver_dir(t: &TestDir) -> PathBuf {
    let dir = t.path("bald-bin");
    if !dir.exists() {
        std::fs::create_dir(&dir).unwrap();
        std::os::unix::fs::symlink(bald_executable(), dir.join("ld")).expect("symlink bald");
    }
    dir
}

pub(crate) fn gcc(t: &TestDir, args: &[&str]) -> Output {
    Command::new("gcc")
        .env("BALD_CACHE", "0")
        .current_dir(t.path(""))
        .arg(format!("-B{}/", driver_dir(t).display()))
        .args(args)
        .output()
        .expect("run gcc")
}

pub(crate) fn gcc_ok(t: &TestDir, args: &[&str]) {
    let out = gcc(t, args);
    assert!(out.status.success(), "gcc {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

pub(crate) fn hex(s: &str) -> u64 {
    u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap()
}

pub(crate) fn host() -> bool {
    if elf_x86_64_host() {
        true
    } else {
        eprintln!("skipping: x86-64 ELF compiler required");
        false
    }
}

pub(crate) fn link(t: &TestDir, linker: &Path, args: &[&str]) -> Output {
    Command::new(linker).env("BALD_CACHE", "0").current_dir(t.path("")).args(args).output().expect("run bald")
}

pub(crate) fn link_ok(t: &TestDir, linker: &Path, args: &[&str]) {
    let out = link(t, linker, args);
    assert!(out.status.success(), "bald {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

pub(crate) fn nm_values(image: &Path) -> Vec<(String, u64)> {
    let out = Command::new("nm").arg(image).output().expect("run nm");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let value = u64::from_str_radix(fields.next()?, 16).ok()?;
            let _kind = fields.next()?;
            Some((fields.next()?.to_string(), value))
        })
        .collect()
}

pub(crate) fn run_ok(command: &mut Command, what: &str) -> Output {
    let out = command.output().unwrap_or_else(|error| panic!("run {what}: {error}"));
    assert!(out.status.success(), "{what} failed: {}", String::from_utf8_lossy(&out.stderr));
    out
}

pub(crate) fn tools(names: &[&str]) -> bool {
    for name in names {
        if !available(name) {
            eprintln!("skipping: {name} is not available");
            return false;
        }
    }
    true
}

pub(crate) fn write(t: &TestDir, name: &str, text: &str) -> PathBuf {
    let path = t.path(name);
    std::fs::write(&path, text).unwrap();
    path
}

pub(crate) fn x86_64_tools() -> bool {
    let ok = cfg!(target_arch = "x86_64") && ["gcc", "readelf"].iter().all(|t| available(t));
    if !ok {
        eprintln!("skipping: needs an x86-64 host with gcc and readelf");
    }
    ok
}

pub(crate) struct BinCase {
    _tmp: tempfile::TempDir,
    pub(crate) dir: PathBuf,
}

impl BinCase {
    pub(crate) fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        for name in ["ld", "ld.lld"] {
            std::os::unix::fs::symlink(bald_executable(), dir.join(name)).unwrap();
        }
        Self { _tmp: tmp, dir }
    }

    pub(crate) fn write(&self, name: &str, text: &str) {
        let path = self.dir.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    /// Assemble `source` into `object`.
    pub(crate) fn assemble(&self, object: &str, source: &str) {
        let src = format!("{object}.s");
        self.write(&src, source);
        let out = Command::new("as").args([src.as_str(), "-o", object]).current_dir(&self.dir).output().unwrap();
        assert!(out.status.success(), "as: {}", String::from_utf8_lossy(&out.stderr));
    }

    pub(crate) fn run(&self, linker: &str, args: &[&str]) -> Output {
        Command::new(self.dir.join(linker))
            .arg("--no-fork")
            .args(args)
            .current_dir(&self.dir)
            .env("BALD_CACHE", "0")
            .output()
            .unwrap()
    }

    pub(crate) fn link(&self, linker: &str, args: &[&str]) {
        let out = self.run(linker, args);
        assert!(out.status.success(), "{linker} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    pub(crate) fn tool(&self, tool: &str, args: &[&str]) -> String {
        let out = Command::new(tool).args(args).current_dir(&self.dir).output().unwrap();
        assert!(out.status.success(), "{tool} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    }
}
