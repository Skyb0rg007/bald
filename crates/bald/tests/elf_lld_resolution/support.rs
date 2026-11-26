//! Helpers shared by this binary's modules.
// Most of this binary's modules run only on Linux; elsewhere their
// helpers here go unused.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::output_ok;
use bald_test_support_base::elf_tools::available;
use bald_test_support_lld::Flavor;
use bald_test_support_lld::reference_lld_path;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::Output;

pub(crate) fn archive(dir: &Path, name: &str, members: &[&str]) {
    let _ = std::fs::remove_file(dir.join(name));
    output_ok(Command::new("llvm-ar").current_dir(dir).arg("rcs").arg(name).args(members), "llvm-ar");
}

/// Write `source` to `<stem>.c` and compile it with `clang -c -O1 -fPIE`
/// plus `flags`.
pub(crate) fn compile(dir: &Path, stem: &str, source: &str, flags: &[&str]) {
    let file = format!("{stem}.c");
    std::fs::write(dir.join(&file), source).unwrap();
    output_ok(
        Command::new("clang")
            .current_dir(dir)
            .args(["-c", "-O1", "-fPIE"])
            .args(flags)
            .arg(&file)
            .arg("-o")
            .arg(format!("{stem}.o")),
        &file,
    );
}

/// Build `lib<stem>.so` (soname `lib<stem>.so`) from `source` with the
/// reference LLD.
pub(crate) fn shared(dir: &Path, stem: &str, source: &str) {
    let file = format!("{stem}.c");
    std::fs::write(dir.join(&file), source).unwrap();
    output_ok(
        Command::new("clang")
            .current_dir(dir)
            .args(["-O1", "-fPIC", "-shared", "-fuse-ld=lld"])
            .arg(format!("--ld-path={}", reference_lld_path(Flavor::LdLld).display()))
            .arg(format!("-Wl,-soname,lib{stem}.so"))
            .arg(&file)
            .arg("-o")
            .arg(format!("lib{stem}.so")),
        &file,
    );
}

pub(crate) struct Case {
    _tmp: tempfile::TempDir,
    pub(crate) dir: PathBuf,
    cflags: &'static [&'static str],
}

impl Case {
    pub(crate) fn new() -> Self {
        Self::with_cflags(&[])
    }

    pub(crate) fn pic() -> Self {
        Self::with_cflags(&["-fPIC"])
    }

    fn with_cflags(cflags: &'static [&'static str]) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let bin = dir.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        bald_test_support_base::fs::make_file_link(bald_executable(), bin.join("ld.lld")).unwrap();
        Self { _tmp: tmp, dir, cflags }
    }

    pub(crate) fn write(&self, name: &str, text: &str) {
        std::fs::write(self.dir.join(name), text).unwrap();
    }

    /// `clang -c -O1 <case flags> <flags> name.c -o name.o`.
    pub(crate) fn cc(&self, name: &str, source: &str, flags: &[&str]) {
        let c = self.dir.join(format!("{name}.c"));
        std::fs::write(&c, source).unwrap();
        let out = Command::new("clang")
            .args(["-c", "-O1"])
            .args(self.cflags)
            .args(flags)
            .arg(&c)
            .arg("-o")
            .arg(self.dir.join(format!("{name}.o")))
            .output()
            .unwrap();
        assert!(out.status.success(), "clang {name}: {}", String::from_utf8_lossy(&out.stderr));
    }

    pub(crate) fn ar(&self, name: &str, members: &[&str]) {
        let out = Command::new("llvm-ar").arg("rcs").arg(name).args(members).current_dir(&self.dir).output().unwrap();
        assert!(out.status.success(), "llvm-ar {name}");
    }

    pub(crate) fn linker(&self, bald: bool) -> PathBuf {
        if bald { self.dir.join("bin/ld.lld") } else { reference_lld_path(Flavor::LdLld) }
    }

    pub(crate) fn link(&self, bald: bool, out: &str, args: &[&str]) -> Output {
        Command::new("clang")
            .env("BALD_CACHE", "0")
            .arg("-fuse-ld=lld")
            .arg(format!("--ld-path={}", self.linker(bald).display()))
            .arg("-o")
            .arg(out)
            .args(args)
            .current_dir(&self.dir)
            .output()
            .unwrap()
    }

    pub(crate) fn run(&self, exe: &str) -> String {
        let out = Command::new(self.dir.join(exe)).current_dir(&self.dir).output().unwrap();
        format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
    }

    pub(crate) fn run_ok(&self, exe: &str) -> String {
        let out = Command::new(self.dir.join(exe)).current_dir(&self.dir).output().unwrap();
        assert!(out.status.success(), "{exe} failed: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    pub(crate) fn both(&self, args: &[&str]) -> (String, String) {
        self.both_with(args, Self::run)
    }

    pub(crate) fn both_with(&self, args: &[&str], run: fn(&Self, &str) -> String) -> (String, String) {
        let reference = self.link(false, "prog_ref", args);
        assert!(reference.status.success(), "LLD link of {args:?}: {}", String::from_utf8_lossy(&reference.stderr));
        let bald = self.link(true, "prog_bald", args);
        let bald = if bald.status.success() {
            run(self, "prog_bald")
        } else {
            format!("bald refused the link: {}", String::from_utf8_lossy(&bald.stderr))
        };
        (run(self, "prog_ref"), bald)
    }
}

pub(crate) fn have_lto() -> bool {
    available("clang")
        && available("llvm-ar")
        && available("llvm-nm")
        && (Path::new("/usr/lib/llvm-18/lib/LLVMgold.so").exists()
            || Command::new("llvm-config").arg("--libdir").output().is_ok_and(|output| {
                output.status.success()
                    && Path::new(String::from_utf8_lossy(&output.stdout).trim()).join("LLVMgold.so").exists()
            }))
}
