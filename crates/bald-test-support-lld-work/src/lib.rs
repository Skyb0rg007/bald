use bald_test_support_base::elf_tools::available;
use bald_test_support_base::{bald_as, bald_executable};
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::Output;

/// Which linker performs a link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Linker {
    Reference,
    Bald,
}

pub const BOTH: [Linker; 2] = [Linker::Reference, Linker::Bald];

pub struct Work {
    pub dir: tempfile::TempDir,
}

impl Work {
    /// A scratch directory, or `None` (after explaining) when a tool is missing.
    pub fn new(tools: &[&str]) -> Option<Work> {
        let work = Self::with_tools(tools)?;
        if !reference_lld_path(Flavor::LdLld).is_file() {
            eprintln!("skipping: no reference ld.lld");
            return None;
        }
        Some(work)
    }

    pub fn with_tools(tools: &[&str]) -> Option<Work> {
        for tool in tools {
            if !available(tool) {
                eprintln!("skipping: {tool} not found");
                return None;
            }
        }
        Some(Work { dir: tempfile::tempdir().expect("create temp dir") })
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    pub fn write(&self, name: &str, text: &str) -> PathBuf {
        let path = self.path(name);
        std::fs::write(&path, text).expect("write input");
        path
    }

    pub fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.path(name)).unwrap_or_else(|err| panic!("read {name}: {err}"))
    }

    pub fn run(&self, program: &Path, args: &[&str]) -> Output {
        Command::new(program)
            .args(args)
            .current_dir(self.dir.path())
            .env("BALD_CACHE", "0")
            .output()
            .unwrap_or_else(|err| panic!("run {}: {err}", program.display()))
    }

    pub fn ok(&self, program: impl AsRef<Path>, args: &[&str]) -> Output {
        let program = program.as_ref();
        let out = self.run(program, args);
        assert!(
            out.status.success(),
            "{} {args:?} failed:\n{}",
            program.display(),
            String::from_utf8_lossy(&out.stderr)
        );
        out
    }

    pub fn stdout(&self, program: impl AsRef<Path>, args: &[&str]) -> String {
        String::from_utf8_lossy(&self.ok(program, args).stdout).into_owned()
    }

    /// Assembles `source` for x86-64 Linux into `name`.
    pub fn asm(&self, name: &str, source: &str) {
        let src = format!("{name}.s");
        self.write(&src, source);
        self.ok("llvm-mc", &["-triple=x86_64-linux-gnu", "-filetype=obj", &src, "-o", name]);
    }

    /// A directory holding a symlink to bald under the personality name `name`,
    /// for `gcc -B<dir>/` (`ld`).
    pub fn bald_dir(&self, name: &str) -> PathBuf {
        let dir = self.path("bald-bin");
        std::fs::create_dir_all(&dir).expect("create bin dir");
        bald_as(&dir, name);
        dir
    }

    pub fn ld_path(&self, linker: Linker) -> PathBuf {
        match linker {
            Linker::Reference => reference_lld_path(Flavor::LdLld),
            Linker::Bald => {
                let dir = self.path("bald-bin");
                let lld = dir.join("ld.lld");
                if !lld.exists() {
                    std::fs::create_dir_all(&dir).expect("create bald dir");
                    std::os::unix::fs::symlink(bald_executable(), &lld).expect("symlink bald as ld.lld");
                }
                lld
            }
        }
    }

    /// Run `ld.lld` (reference or bald) directly.
    pub fn ld(&self, linker: Linker, args: &[&str]) -> Output {
        self.run(&self.ld_path(linker), args)
    }

    /// Links with `ld.lld` (LLD 23 or bald under that name); must succeed.
    pub fn ld_ok(&self, linker: Linker, args: &[&str]) -> Output {
        let out = self.ld(linker, args);
        assert!(out.status.success(), "{linker:?} ld.lld {args:?} failed:\n{}", String::from_utf8_lossy(&out.stderr));
        out
    }

    /// Link through clang with `-fuse-ld=lld --ld-path=<linker>`.
    pub fn clang_link(&self, linker: Linker, args: &[&str]) {
        let ld_path = format!("--ld-path={}", self.ld_path(linker).display());
        let mut all = vec!["-fuse-ld=lld", ld_path.as_str()];
        all.extend_from_slice(args);
        let out = self.run(Path::new("clang"), &all);
        assert!(
            out.status.success(),
            "{linker:?} clang link {args:?} failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    pub fn readelf(&self, args: &[&str], file: &str) -> String {
        let mut all = vec!["-W"];
        all.extend_from_slice(args);
        all.push(file);
        let out = self.run(Path::new("llvm-readelf"), &all);
        assert!(out.status.success(), "llvm-readelf {all:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    pub fn needed(&self, file: &str) -> Vec<String> {
        let out = self.ok("llvm-readelf", &["-d", file]);
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter(|line| line.contains("(NEEDED)"))
            .filter_map(|line| Some(line.split('[').nth(1)?.trim_end_matches(']').to_owned()))
            .collect()
    }
}
