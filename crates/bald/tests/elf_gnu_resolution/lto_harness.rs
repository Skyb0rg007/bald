#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

//! The GNU-reference harness the LTO resolution tests share: a scratch
//! directory with `bald/ld` and `gnu/ld` driver directories, in which a
//! program links with each and runs.

use std::path::{Path, PathBuf};
use std::process::Command;

use crate::support::{needed, works};
use bald_test_support_base::bald_executable;

pub(crate) const GNU_LD: &str = "/opt/bald-test/binutils-2.44/bin/ld";

/// How a test file links and runs its programs.
#[derive(Clone, Copy)]
pub(crate) struct Style {
    /// Link with `-L.` and an rpath of the directory; otherwise with `-O1`,
    /// running with the directory as `LD_LIBRARY_PATH`.
    pub(crate) search_dir: bool,
    /// A program that fails at run time fails the test.
    pub(crate) must_run: bool,
    /// Follow the output with `needed: <DT_NEEDED other than libc>`.
    pub(crate) needed: bool,
    /// The source of a `dlopen` driver that runs an output linked with
    /// `-shared`; a program that fails then adds `exit: <status>`.
    pub(crate) shared_driver: Option<&'static str>,
}

pub(crate) struct Case {
    _tmp: tempfile::TempDir,
    pub(crate) dir: PathBuf,
    style: Style,
}

impl Case {
    /// A scratch directory with `bald/ld` and `gnu/ld` driver directories;
    /// `None` (test skipped) when gcc or ar is missing.
    pub(crate) fn new(style: Style) -> Option<Self> {
        Self::with_gnu(style, Path::new(GNU_LD))
    }

    /// [`Case::new`], with `reference` as `gnu/ld`.
    pub(crate) fn with_gnu(style: Style, reference: &Path) -> Option<Self> {
        if !works("gcc", &["--version"]) || !works("ar", &["--version"]) {
            eprintln!("skipping: gcc or ar unavailable");
            return None;
        }
        let tmp = tempfile::tempdir().expect("temp dir");
        Some(Self::linkers(tmp, style, reference))
    }

    /// A scratch directory; `None` (test skipped) when `gcc -flto` (and, for
    /// `clang`, clang with the LLVM gold plugin) cannot be used here.
    pub(crate) fn new_lto(style: Style, clang: bool) -> Option<Self> {
        Self::with_gnu_lto(style, clang, Path::new(GNU_LD))
    }

    /// [`Case::new_lto`], with `reference` as `gnu/ld`.
    pub(crate) fn with_gnu_lto(style: Style, clang: bool, reference: &Path) -> Option<Self> {
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path();
        std::fs::write(dir.join("probe.c"), "int probe(void) { return 0; }\n").unwrap();
        let mut ok = works("ar", &["--version"])
            && Command::new("gcc")
                .args(["-flto", "-c", "probe.c", "-o", "probe.o"])
                .current_dir(dir)
                .output()
                .is_ok_and(|out| out.status.success());
        if clang {
            ok &= Command::new("clang")
                .args(["-flto", "-c", "probe.c", "-o", "probe_ir.o"])
                .current_dir(dir)
                .output()
                .is_ok_and(|out| out.status.success())
                && llvm_gold();
        }
        if !ok {
            eprintln!("skipping: gcc -flto, clang LLVMgold or ar unavailable");
            return None;
        }
        Some(Self::linkers(tmp, style, reference))
    }

    fn linkers(tmp: tempfile::TempDir, style: Style, reference: &Path) -> Self {
        let dir = tmp.path().to_path_buf();
        for (name, linker) in [("bald", bald_executable()), ("gnu", reference.to_path_buf())] {
            let bin = dir.join(name);
            std::fs::create_dir(&bin).unwrap();
            for alias in ["ld", "ld.bfd"] {
                std::os::unix::fs::symlink(&linker, bin.join(alias)).unwrap();
            }
        }
        Self { _tmp: tmp, dir, style }
    }

    /// Whether `driver -flto` objects can be built and linked here (for
    /// clang: the LLVM gold plugin is installed).
    pub(crate) fn lto(&self, driver: &str) -> bool {
        self.write("probe.c", "int probe(void) { return 0; }\n");
        let built = Command::new(driver)
            .args(["-flto", "-c", "probe.c", "-o", "probe_ir.o"])
            .current_dir(&self.dir)
            .output()
            .is_ok_and(|out| out.status.success());
        let plugin = driver != "clang" || llvm_gold();
        built && plugin
    }

    pub(crate) fn write(&self, name: &str, text: &str) {
        std::fs::write(self.dir.join(name), text).unwrap();
    }

    pub(crate) fn run(&self, program: &str, args: &[&str]) {
        let out = Command::new(program).args(args).current_dir(&self.dir).output().unwrap();
        assert!(out.status.success(), "{program} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    /// `<driver> -B<linker>/ <args> -o <out>` (with the flags [`Style`]
    /// adds), then runs the program: its output, as [`Style`] reports it, or
    /// `link failed: <diagnostics>`.
    pub(crate) fn link_and_run(&self, linker: &str, driver: &str, out: &str, args: &[&str]) -> String {
        let style = self.style;
        let mut command = Command::new(driver);
        if driver == "clang" {
            command.arg("-fuse-ld=bfd");
        }
        command.arg(format!("-B{}/{linker}/", self.dir.display()));
        if style.search_dir {
            command.arg("-L.").args(args).arg(format!("-Wl,-rpath,{}", self.dir.display()));
        } else {
            command.arg("-O1").args(args);
        }
        let link = command.arg("-o").arg(out).current_dir(&self.dir).env("BALD_CACHE", "0").output().unwrap();
        if !link.status.success() {
            return format!("link failed: {}", String::from_utf8_lossy(&link.stderr));
        }
        let mut program = match style.shared_driver {
            Some(source) if args.contains(&"-shared") => {
                if !self.dir.join("drv").exists() {
                    self.write("drv.c", source);
                    self.run("gcc", &["-O1", "drv.c", "-o", "drv", "-ldl"]);
                }
                let mut program = Command::new(self.dir.join("drv"));
                program.arg(self.dir.join(out));
                program
            }
            _ => Command::new(self.dir.join(out)),
        };
        program.current_dir(&self.dir);
        if !style.search_dir {
            program.env("LD_LIBRARY_PATH", &self.dir);
        }
        let run = program.output().unwrap();
        if style.must_run {
            assert!(run.status.success(), "{linker} {out} runtime failed: {run:?}");
        }
        let mut text = String::from_utf8_lossy(&run.stdout).into_owned();
        if style.shared_driver.is_some() && !run.status.success() {
            text.push_str(&format!("exit: {}\n", run.status));
        }
        if style.needed {
            text.push_str(&format!("needed: {}\n", needed(&self.dir.join(out)).join(" ")));
        }
        text
    }

    /// COMMON probes are optional for claim-file-v2 and retained by legacy hooks.
    pub(crate) fn check_probe(&self, out: &str, args: &[&str], known: &[&str]) -> String {
        let expected = self.link_and_run("gnu", "gcc", &format!("{out}.gnu"), args);
        assert!(known.contains(&expected.as_str()), "GNU probe behavior changed ({out}): {expected:?}");
        let bald = self.link_and_run("bald", "gcc", &format!("{out}.bald"), args);
        if bald == expected { String::new() } else { format!("{out}: GNU gave {expected:?}, bald gave {bald:?}") }
    }

    /// Links with bald; when GNU ld 2.44 is installed, first checks that it
    /// still gives `expected`. Returns a failure line, or an empty string.
    pub(crate) fn check(&self, driver: &str, out: &str, args: &[&str], expected: &str, why: &str) -> String {
        if Path::new(GNU_LD).is_file() {
            let reference = self.link_and_run("gnu", driver, &format!("{out}.gnu"), args);
            assert_eq!(reference, expected, "GNU ld 2.44 reference changed ({out})");
        }
        let bald = self.link_and_run("bald", driver, &format!("{out}.bald"), args);
        if bald != expected {
            return format!("{out}: {why}: expected {expected:?}, bald gave {bald:?}");
        }
        String::new()
    }
}

/// Whether clang has the LLVM gold plugin.
fn llvm_gold() -> bool {
    Command::new("clang")
        .arg("-print-file-name=LLVMgold.so")
        .output()
        .is_ok_and(|out| Path::new(String::from_utf8_lossy(&out.stdout).trim()).is_file())
}
