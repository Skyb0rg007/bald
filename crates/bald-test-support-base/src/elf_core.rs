use std::path::{Path, PathBuf};

use std::process::{Command, Output};

/// Can this host assemble the x86-64 Linux ELF these tests are built from?
///
/// The fixtures are x86-64 AT&T assembly with Linux syscall stubs, and 21 of
/// them execute the linked binary. Neither works on an arm64 macOS host,
/// where `cc` is an arm64 Mach-O compiler — the suite failed 172 times for
/// one environmental reason. Probe once and skip VISIBLY instead:
/// scripts/test-all.sh counts "skipping:" lines, so the census reports
/// exactly what this host did not run.
pub fn elf_x86_64_host() -> bool {
    static OK: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *OK.get_or_init(|| {
        let Ok(d) = tempfile::tempdir() else {
            return false;
        };
        let s = d.path().join("probe.s");
        if std::fs::write(
            &s,
            ".text\n.globl _start\n_start:\n mov $60, %rax\n syscall\n",
        )
        .is_err()
        {
            return false;
        }
        Command::new("cc")
            .arg("-c")
            .arg("-o")
            .arg(d.path().join("probe.o"))
            .arg(&s)
            .output()
            .map(|r| r.status.success())
            .unwrap_or(false)
    })
}

pub struct TestDir {
    pub dir: tempfile::TempDir,
    pub objects: Vec<PathBuf>,
}

impl Default for TestDir {
    fn default() -> Self {
        Self::new()
    }
}

impl TestDir {
    pub fn new() -> Self {
        TestDir {
            dir: tempfile::tempdir().expect("create temp dir"),
            objects: Vec::new(),
        }
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// Compile a source file (C or assembly, by extension) to an object file.
    pub fn compile(&mut self, name: &str, source: &str, extra_flags: &[&str]) -> PathBuf {
        let src = self.path(name);
        std::fs::write(&src, source).expect("write source");
        let obj = src.with_extension("o");
        let out = Command::new("cc")
            .arg("-c")
            .args(extra_flags)
            .arg("-o")
            .arg(&obj)
            .arg(&src)
            .output()
            .expect("run cc");
        assert!(
            out.status.success(),
            "cc failed for {name}:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        self.objects.push(obj.clone());
        obj
    }

    /// Compile C++ (with vague-linkage / COMDAT-producing settings sane for
    /// freestanding tests).
    pub fn compile_cxx(&mut self, name: &str, source: &str, extra_flags: &[&str]) -> PathBuf {
        let src = self.path(name);
        std::fs::write(&src, source).expect("write source");
        let obj = src.with_extension("o");
        let out = Command::new("c++")
            .args([
                "-c",
                "-ffreestanding",
                "-fno-pic",
                "-fno-exceptions",
                "-fno-rtti",
                "-fno-asynchronous-unwind-tables",
                "-fno-threadsafe-statics",
            ])
            .args(extra_flags)
            .arg("-o")
            .arg(&obj)
            .arg(&src)
            .output()
            .expect("run c++");
        assert!(
            out.status.success(),
            "c++ failed for {name}:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        self.objects.push(obj.clone());
        obj
    }

    /// Compile a source file without adding it to the link line (for archive
    /// members).
    pub fn obj(&mut self, name: &str, source: &str, extra_flags: &[&str]) -> PathBuf {
        let o = self.compile(name, source, extra_flags);
        self.objects.pop();
        o
    }

    /// Create an archive from member objects and add it to the link line.
    pub fn archive(&mut self, name: &str, members: &[&Path], ar_flags: &str) -> PathBuf {
        let path = self.path(name);
        let out = Command::new("ar")
            .arg(ar_flags)
            .arg(&path)
            .args(members)
            .output()
            .expect("run ar");
        assert!(
            out.status.success(),
            "ar failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        self.objects.push(path.clone());
        path
    }

    /// Link all compiled objects with bald.
    pub fn link(&self, extra_args: &[&str]) -> (PathBuf, Output) {
        let exe = self.path("out");
        let out = Command::new(crate::bald_executable())
            .arg("-o")
            .arg(&exe)
            .args(extra_args)
            .args(&self.objects)
            .output()
            .expect("run bald");
        (exe, out)
    }

    pub fn link_ok(&self, extra_args: &[&str]) -> PathBuf {
        let (exe, out) = self.link(extra_args);
        assert!(
            out.status.success(),
            "bald failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        exe
    }
}

pub fn run(exe: &Path) -> Output {
    Command::new(exe).output().expect("run linked executable")
}
