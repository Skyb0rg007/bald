//! Helpers shared by this binary's modules.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_base::elf_tools::{available, clang_object};
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::Output;

pub(crate) fn assemble(dir: &Path, name: &str, source: &str) -> PathBuf {
    let src = dir.join(format!("{name}.s"));
    std::fs::write(&src, format!("{source}\n.section .note.GNU-stack,\"\",@progbits\n")).unwrap();
    let obj = dir.join(format!("{name}.o"));
    let out = Command::new("llvm-mc")
        .args(["-filetype=obj", "-triple", "x86_64-linux-gnu"])
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .output()
        .unwrap();
    assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

pub(crate) fn bald_as(dir: &Path, name: &str) -> Command {
    let link = bald_test_support_base::bald_as(dir, name);
    let mut command = Command::new(link);
    command.env("BALD_CACHE", "0").current_dir(dir);
    command
}

pub(crate) fn have(tool: &str) -> bool {
    let found = available(tool);
    if !found {
        eprintln!("skipping: {tool} missing");
    }
    found
}

pub(crate) fn ok(command: &mut Command, what: &str) -> Output {
    let output = command.output().unwrap();
    assert!(output.status.success(), "{what} failed: {}", String::from_utf8_lossy(&output.stderr));
    output
}

pub(crate) fn run(cmd: &mut Command) -> Output {
    cmd.env("BALD_CACHE", "0").output().expect("spawn")
}

pub(crate) fn runs(tool: &str, probe: &str) -> bool {
    Command::new(tool).arg(probe).output().is_ok_and(|o| o.status.success())
}

pub(crate) fn show(out: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
}

pub(crate) fn tool(name: &str, args: &[&str], image: &Path) -> String {
    let out = Command::new(name).args(args).arg(image).output().unwrap();
    assert!(out.status.success(), "{name}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

pub(crate) fn write(dir: &Path, name: &str, text: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, text).unwrap();
    path
}

pub(crate) fn x86_64(t: &TestDir, name: &str, source: &str) -> PathBuf {
    clang_object(&t.path(name), source, &["-target", "x86_64-linux-gnu"])
}

pub(crate) struct Work {
    dir: tempfile::TempDir,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum Linker {
    Reference,
    Bald,
}

impl Work {
    /// A scratch directory, or `None` (after explaining) when a tool is missing.
    pub(crate) fn new(tools: &[&str]) -> Option<Work> {
        for tool in tools {
            if !available(tool) {
                eprintln!("skipping: {tool} not found");
                return None;
            }
        }
        if !reference_lld_path(Flavor::LdLld).is_file() {
            eprintln!("skipping: no reference ld.lld");
            return None;
        }
        Some(Work { dir: tempfile::tempdir().expect("create temp dir") })
    }

    pub(crate) fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    pub(crate) fn write(&self, name: &str, text: &str) {
        std::fs::write(self.path(name), text).expect("write input");
    }

    pub(crate) fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.path(name)).unwrap_or_else(|err| panic!("read {name}: {err}"))
    }

    pub(crate) fn run(&self, program: &Path, args: &[&str]) -> Output {
        Command::new(program)
            .args(args)
            .current_dir(self.dir.path())
            .env("BALD_CACHE", "0")
            .output()
            .unwrap_or_else(|err| panic!("run {}: {err}", program.display()))
    }

    pub(crate) fn ok(&self, program: &str, args: &[&str]) -> Output {
        let out = self.run(Path::new(program), args);
        assert!(out.status.success(), "{program} {args:?} failed:\n{}", String::from_utf8_lossy(&out.stderr));
        out
    }

    /// Assembles `source` for x86-64 Linux into `name`.
    pub(crate) fn asm(&self, name: &str, source: &str) {
        let src = format!("{name}.s");
        self.write(&src, source);
        self.ok("llvm-mc", &["-triple=x86_64-linux-gnu", "-filetype=obj", &src, "-o", name]);
    }

    pub(crate) fn ld_path(&self, linker: Linker) -> PathBuf {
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

    pub(crate) fn ld(&self, linker: Linker, args: &[&str]) -> Output {
        self.run(&self.ld_path(linker), args)
    }

    /// Links with `ld.lld` (LLD 23 or bald under that name); must succeed.
    pub(crate) fn ld_ok(&self, linker: Linker, args: &[&str]) -> Output {
        let out = self.ld(linker, args);
        assert!(out.status.success(), "{linker:?} ld.lld {args:?} failed:\n{}", String::from_utf8_lossy(&out.stderr));
        out
    }

    pub(crate) fn needed(&self, file: &str) -> Vec<String> {
        let out = self.ok("llvm-readelf", &["-d", file]);
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter(|line| line.contains("(NEEDED)"))
            .filter_map(|line| Some(line.split('[').nth(1)?.trim_end_matches(']').to_owned()))
            .collect()
    }
}

pub(crate) fn link(t: &TestDir, lld: bool, inputs: &[&Path], flags: &[&str]) -> Output {
    let program = if lld { bald_test_support_base::bald_as(t.dir.path(), "ld.lld") } else { bald_executable() };
    Command::new(program)
        .env("BALD_CACHE", "off")
        .args(["--no-fork", "-o"])
        .arg(t.path("image"))
        .args(flags)
        .args(inputs)
        .output()
        .unwrap()
}
