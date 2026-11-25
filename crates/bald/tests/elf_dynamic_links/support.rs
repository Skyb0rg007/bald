//! Helpers shared by this binary's modules.

use bald_test_support_base::cross::sysroot_path;
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_base::elf_libc::glibc_static_available;
use bald_test_support_base::elf_tools::available;
use bald_test_support_base::fs::make_file_link;
use bald_test_support_base::{bald_as, bald_executable};
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::Output;

pub(crate) fn assemble(dir: &Path, triple: &str, name: &str, source: &str) -> PathBuf {
    let src = dir.join(format!("{name}.s"));
    std::fs::write(&src, source).unwrap();
    let obj = dir.join(format!("{name}.o"));
    let out = Command::new("llvm-mc")
        .args(["-filetype=obj", "-triple", triple])
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .output()
        .unwrap();
    assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

/// A directory holding bald symlinks named `ld` and `ld.lld`, for `gcc -B`.
pub(crate) fn bald_bin(dir: &Path) -> PathBuf {
    let bin = dir.join("bald-bin");
    std::fs::create_dir_all(&bin).expect("create bin dir");
    for name in ["ld", "ld.lld"] {
        std::os::unix::fs::symlink(bald_executable(), bin.join(name)).expect("symlink bald");
    }
    bin
}

/// A directory holding a symlink to bald under the personality name `name`,
/// for `gcc -B<dir>/` (`ld`).
pub(crate) fn bald_dir(t: &TestDir, name: &str) -> PathBuf {
    let dir = t.path("bald-bin");
    std::fs::create_dir_all(&dir).unwrap();
    bald_as(&dir, name);
    dir
}

pub(crate) fn host() -> bool {
    if elf_x86_64_host() && glibc_static_available() {
        true
    } else {
        eprintln!("skipping: x86-64 ELF compiler and glibc required");
        false
    }
}

pub(crate) fn link(dir: &Path, flavor: &str, args: &[&str]) -> Output {
    Command::new(bald_as(dir, flavor)).current_dir(dir).env("BALD_CACHE", "0").args(args).output().unwrap()
}

pub(crate) fn linked(dir: &Path, flavor: &str, args: &[&str]) {
    let out = link(dir, flavor, args);
    assert!(out.status.success(), "bald as {flavor} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

pub(crate) fn mc(t: &TestDir, name: &str, source: &str) -> PathBuf {
    let src = t.path(&format!("{name}.s"));
    std::fs::write(&src, source).unwrap();
    let obj = t.path(&format!("{name}.o"));
    let out = Command::new("llvm-mc")
        .args(["-triple=x86_64-linux-gnu", "-filetype=obj", "-o"])
        .arg(&obj)
        .arg(&src)
        .output()
        .expect("run llvm-mc");
    assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

pub(crate) fn ok(command: &mut Command, what: &str) -> String {
    let out = output(command);
    assert!(
        out.status.success(),
        "{what} failed:\n{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

pub(crate) fn output(command: &mut Command) -> Output {
    command.env("BALD_CACHE", "0").output().expect("spawn")
}

pub(crate) fn run_ok(command: &mut Command, what: &str) -> Output {
    let out = command.output().unwrap_or_else(|error| panic!("run {what}: {error}"));
    assert!(
        out.status.success(),
        "{what} failed: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

pub(crate) fn s(path: &Path) -> &str {
    path.to_str().unwrap()
}

pub(crate) fn script(t: &TestDir, name: &str, text: &str) -> String {
    std::fs::write(t.path(name), text).unwrap();
    format!("--version-script={}", t.path(name).display())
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

pub(crate) struct Case {
    _tmp: tempfile::TempDir,
    pub(crate) dir: PathBuf,
    pinned: bool,
}

impl Case {
    pub(crate) fn new() -> Self {
        Self::with_links(&["ld", "ld.lld"])
    }

    pub(crate) fn with_links(names: &[&str]) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        for name in names {
            std::os::unix::fs::symlink(bald_executable(), dir.join(name)).unwrap();
        }
        Self { _tmp: tmp, dir, pinned: false }
    }

    pub(crate) fn pinned() -> Self {
        Self { pinned: true, ..Self::new() }
    }

    pub(crate) fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    pub(crate) fn write(&self, name: &str, text: &str) {
        std::fs::write(self.path(name), text).unwrap();
    }

    pub(crate) fn tool(&self, tool: &str, args: &[&str]) -> String {
        let out = Command::new(tool).args(args).current_dir(&self.dir).output().unwrap();
        assert!(out.status.success(), "{tool} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    pub(crate) fn asm(&self, triple: &str, name: &str, source: &str) -> String {
        self.asm_with(triple, &[], name, source)
    }

    pub(crate) fn asm_with(&self, triple: &str, attrs: &[&str], name: &str, source: &str) -> String {
        self.write(&format!("{name}.s"), source);
        let obj = format!("{name}.o");
        let out = Command::new("llvm-mc")
            .args(["-filetype=obj", "-triple", triple])
            .args(attrs)
            .args([&format!("{name}.s"), "-o", &obj])
            .current_dir(&self.dir)
            .output()
            .unwrap();
        assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
        obj
    }

    /// Assemble x86-64 `source` with GNU as into `name`.
    pub(crate) fn assemble(&self, name: &str, source: &str) {
        self.write(&format!("{name}.s"), source);
        self.tool("as", &[&format!("{name}.s"), "-o", name]);
    }

    pub(crate) fn cc(&self, target: &str, flags: &[&str], name: &str, source: &str) -> String {
        self.write(&format!("{name}.c"), source);
        let obj = format!("{name}.o");
        let out = Command::new("clang")
            .arg(format!("--target={target}"))
            .args(["-O1", "-fno-asynchronous-unwind-tables"])
            .args(flags)
            .args(["-c", &format!("{name}.c"), "-o", &obj])
            .current_dir(&self.dir)
            .output()
            .unwrap();
        assert!(out.status.success(), "clang: {}", String::from_utf8_lossy(&out.stderr));
        obj
    }

    pub(crate) fn yaml(&self, name: &str, source: &str) -> String {
        self.write(&format!("{name}.yaml"), source);
        let obj = format!("{name}.o");
        self.tool("yaml2obj", &[&format!("{name}.yaml"), "-o", &obj]);
        obj
    }

    /// bald run as `flavor` (`ld` or `ld.lld`).
    pub(crate) fn run(&self, flavor: &str, args: &[&str]) -> Output {
        let mut command = Command::new(self.path(flavor));
        if self.pinned {
            command.args(["--no-fork", "--threads=1"]);
            command.arg(if flavor == "ld.lld" { "--personality=lld" } else { "--personality=gnu" });
        }
        command.args(args).current_dir(&self.dir).env("BALD_CACHE", "0").output().unwrap()
    }

    pub(crate) fn link(&self, flavor: &str, args: &[&str]) -> String {
        let out = self.run(flavor, args);
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(out.status.success(), "{flavor} {args:?}: {stderr}");
        stderr
    }

    /// Exit status of `image` run under `qemu` (-1 for a signal).
    pub(crate) fn exit_status(&self, qemu: &str, image: &str) -> i32 {
        let out = Command::new(qemu).arg(self.path(image)).current_dir(&self.dir).output().unwrap();
        out.status.code().unwrap_or(-1)
    }

    pub(crate) fn readelf(&self, args: &[&str]) -> String {
        let out = Command::new("llvm-readelf").args(args).current_dir(&self.dir).output().unwrap();
        assert!(out.status.success(), "llvm-readelf: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    pub(crate) fn dynamic_relocations(&self, image: &str) -> String {
        let out = Command::new("llvm-readelf").arg("-rW").arg(self.path(image)).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    }
}

pub(crate) struct ClangDir {
    dir: tempfile::TempDir,
}

impl ClangDir {
    pub(crate) fn new(names: &[&str]) -> Option<Self> {
        tools(names).then(|| Self { dir: tempfile::tempdir().unwrap() })
    }

    pub(crate) fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    pub(crate) fn asm(&self, triple: &str, name: &str, source: &str) -> PathBuf {
        let src = self.path(&format!("{name}.s"));
        std::fs::write(&src, source).unwrap();
        let obj = self.path(&format!("{name}.o"));
        let out = Command::new("clang")
            .arg(format!("--target={triple}"))
            .arg("-c")
            .arg(&src)
            .arg("-o")
            .arg(&obj)
            .output()
            .unwrap();
        assert!(out.status.success(), "clang {name}: {}", String::from_utf8_lossy(&out.stderr));
        obj
    }

    pub(crate) fn cc(&self, triple: &str, name: &str, source: &str) -> PathBuf {
        let src = self.path(&format!("{name}.c"));
        std::fs::write(&src, source).unwrap();
        let obj = self.path(&format!("{name}.o"));
        let out = Command::new("clang")
            .arg(format!("--target={triple}"))
            .args(["-O1", "-fPIC", "-c"])
            .arg(&src)
            .arg("-o")
            .arg(&obj)
            .output()
            .unwrap();
        assert!(out.status.success(), "clang {name}: {}", String::from_utf8_lossy(&out.stderr));
        obj
    }

    /// bald in its default GNU ld personality.
    pub(crate) fn gnu(&self, args: &[&str]) -> Output {
        Command::new(bald_executable()).env("BALD_CACHE", "0").current_dir(self.dir.path()).args(args).output().unwrap()
    }

    /// bald invoked as `ld.lld`.
    pub(crate) fn lld(&self, args: &[&str]) -> Output {
        let driver = self.path("ld.lld");
        if !driver.exists() {
            make_file_link(bald_executable(), &driver).unwrap();
        }
        Command::new(driver).env("BALD_CACHE", "0").current_dir(self.dir.path()).args(args).output().unwrap()
    }

    pub(crate) fn tool(&self, tool: &str, args: &[&str], file: &str) -> String {
        let out = Command::new(tool).current_dir(self.dir.path()).args(args).arg(self.path(file)).output().unwrap();
        assert!(out.status.success(), "{tool}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).into_owned()
    }
}

/// Which linker performs a link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Linker {
    Reference,
    Bald,
}

pub(crate) const BOTH: [Linker; 2] = [Linker::Reference, Linker::Bald];

pub(crate) struct Work {
    pub(crate) dir: tempfile::TempDir,
    bald_lld: PathBuf,
}

impl Work {
    pub(crate) fn new(tools: &[&str]) -> Option<Self> {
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
        let dir = tempfile::tempdir().expect("create temp dir");
        let bald_dir = dir.path().join("bald-bin");
        std::fs::create_dir(&bald_dir).expect("create bald dir");
        let bald_lld = bald_dir.join("ld.lld");
        std::os::unix::fs::symlink(bald_executable(), &bald_lld).expect("symlink bald as ld.lld");
        Some(Self { dir, bald_lld })
    }

    pub(crate) fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    pub(crate) fn write(&self, name: &str, text: &str) -> PathBuf {
        let path = self.path(name);
        std::fs::write(&path, text).expect("write input");
        path
    }

    pub(crate) fn ld_path(&self, linker: Linker) -> PathBuf {
        match linker {
            Linker::Reference => reference_lld_path(Flavor::LdLld),
            Linker::Bald => self.bald_lld.clone(),
        }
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

    /// Run `ld.lld` (reference or bald) directly.
    pub(crate) fn ld(&self, linker: Linker, args: &[&str]) -> Output {
        self.run(&self.ld_path(linker), args)
    }

    pub(crate) fn ld_ok(&self, linker: Linker, args: &[&str]) {
        let out = self.ld(linker, args);
        assert!(out.status.success(), "{linker:?} ld.lld {args:?} failed:\n{}", String::from_utf8_lossy(&out.stderr));
    }

    /// Link through clang with `-fuse-ld=lld --ld-path=<linker>`.
    pub(crate) fn clang_link(&self, linker: Linker, args: &[&str]) {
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

    pub(crate) fn readelf(&self, args: &[&str], file: &str) -> String {
        let mut all = vec!["-W"];
        all.extend_from_slice(args);
        all.push(file);
        let out = self.run(Path::new("llvm-readelf"), &all);
        assert!(out.status.success(), "llvm-readelf {all:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).into_owned()
    }
}

pub(crate) fn run(cmd: &mut Command, what: &str) -> Output {
    let out = cmd.env("BALD_CACHE", "0").output().unwrap();
    assert!(
        out.status.success(),
        "{what} failed (status {:?}):\n{}{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr).lines().take(8).collect::<Vec<_>>().join("\n")
    );
    out
}

pub(crate) fn llvm_mc(dir: &Path, triple: &str, name: &str, source: &str) -> PathBuf {
    let src = dir.join(format!("{name}.s"));
    std::fs::write(&src, source).unwrap();
    let obj = dir.join(format!("{name}.o"));
    run(
        Command::new("llvm-mc").arg(format!("--triple={triple}")).arg("--filetype=obj").arg(&src).arg("-o").arg(&obj),
        "llvm-mc",
    );
    obj
}

pub(crate) fn x86_64_assemble(dir: &Path, name: &str, source: &str) -> PathBuf {
    assemble(dir, "x86_64-linux-gnu", name, source)
}

pub(crate) fn succeeded(out: &Output, what: &str) {
    assert!(out.status.success(), "{what}: {}", String::from_utf8_lossy(&out.stderr));
}

/// Target description: compiler with its flags, and the runner prefix.
pub(crate) struct Target {
    pub(crate) gcc: &'static str,
    pub(crate) cflags: &'static [&'static str],
    pub(crate) qemu: Option<(&'static str, &'static str)>,
}

impl Target {
    pub(crate) fn usable(&self) -> bool {
        if !tools(&[self.gcc]) {
            return false;
        }
        match self.qemu {
            Some((qemu, sysroot)) => {
                if !tools(&[qemu]) || !sysroot_path(sysroot).join("lib").exists() {
                    eprintln!("skipping: no {qemu} sysroot");
                    return false;
                }
                true
            }
            None => true,
        }
    }

    /// `gcc` with bald as the linker (through `-B`).
    pub(crate) fn gcc(&self, dir: &Path, bin: &Path) -> Command {
        let mut command = Command::new(self.gcc);
        command.current_dir(dir).env("BALD_CACHE", "0").args(self.cflags).arg(format!("-B{}/", bin.display()));
        command
    }

    pub(crate) fn run(&self, dir: &Path, exe: &str) -> String {
        let out = match self.qemu {
            Some((qemu, sysroot)) => run_ok(
                Command::new(qemu).current_dir(dir).arg("-L").arg(sysroot_path(sysroot)).arg(format!("./{exe}")),
                qemu,
            ),
            None if self.cflags.contains(&"-m32") && std::env::var_os("BALD_TEST_I386_RUNNER").is_some() => run_ok(
                Command::new(std::env::var_os("BALD_TEST_I386_RUNNER").unwrap())
                    .arg(format!("./{exe}"))
                    .current_dir(dir),
                exe,
            ),
            None => run_ok(Command::new(format!("./{exe}")).current_dir(dir), exe),
        };
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    /// Runs `exe`, returning its stdout followed by its stderr (the loader's
    /// diagnostics), and whether it exited successfully.
    pub(crate) fn run_status(&self, dir: &Path, exe: &str) -> (String, bool) {
        let mut command = match self.qemu {
            Some((qemu, sysroot)) => {
                let mut command = Command::new(qemu);
                command.arg("-L").arg(sysroot_path(sysroot)).arg(format!("./{exe}"));
                command
            }
            None => Command::new(format!("./{exe}")),
        };
        let out = command.current_dir(dir).env_remove("LD_LIBRARY_PATH").output().expect("run program");
        (
            format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)),
            out.status.success(),
        )
    }
}
