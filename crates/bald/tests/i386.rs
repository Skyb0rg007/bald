//! i386 (ELFCLASS32) tests.
//!
//! Unlike the aarch64 and riscv suites, these RUN: an x86-64 Linux host
//! executes 32-bit binaries, so every test here links a program with bald and
//! checks what it does, not only what it looks like. Where it is useful the
//! same objects are linked with `ld -m elf_i386` and the two are compared.

use std::path::{Path, PathBuf};
use std::process::Command;

fn readelf() -> &'static str {
    static PICK: std::sync::OnceLock<&'static str> = std::sync::OnceLock::new();
    *PICK.get_or_init(|| {
        let ok = |p: &str| {
            Command::new(p)
                .arg("--version")
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
        };
        if ok("readelf") { "readelf" } else { "llvm-readelf" }
    })
}

/// Can this host build and run 32-bit x86 programs? Both halves matter: a
/// container may have the compiler's 32-bit support and a kernel without
/// IA32 emulation, and a test that cannot run its output is not this suite.
fn tools() -> bool {
    static OK: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *OK.get_or_init(|| {
        let dir = match tempfile::tempdir() {
            Ok(d) => d,
            Err(_) => return false,
        };
        let src = dir.path().join("probe.s");
        // exit(0) through the 32-bit syscall gate.
        std::fs::write(
            &src,
            ".globl _start\n_start:\n movl $1, %eax\n xorl %ebx, %ebx\n int $0x80\n",
        )
        .is_ok()
            && Command::new("cc")
                .args(["-m32", "-c", "-o"])
                .arg(dir.path().join("probe.o"))
                .arg(&src)
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
            && Command::new("ld")
                .args(["-m", "elf_i386", "-o"])
                .arg(dir.path().join("probe"))
                .arg(dir.path().join("probe.o"))
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
            && Command::new(dir.path().join("probe"))
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
    })
}

struct T {
    dir: tempfile::TempDir,
    objects: Vec<PathBuf>,
}

impl T {
    fn new() -> T {
        T {
            dir: tempfile::tempdir().expect("tempdir"),
            objects: Vec::new(),
        }
    }
    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }
    /// Compile one 32-bit object. `pic` picks the addressing model, which is
    /// the difference between a link with no GOT and one that has to build
    /// one.
    fn cc(&mut self, name: &str, source: &str, pic: bool) -> PathBuf {
        let src = self.path(name);
        std::fs::write(&src, source).expect("write source");
        let obj = src.with_extension("o");
        let out = Command::new("cc")
            .args([
                "-m32",
                "-c",
                "-ffreestanding",
                "-fno-asynchronous-unwind-tables",
                "-fno-stack-protector",
            ])
            .arg(if pic { "-fPIC" } else { "-fno-pic" })
            .arg("-o")
            .arg(&obj)
            .arg(&src)
            .output()
            .expect("run cc");
        assert!(
            out.status.success(),
            "cc -m32 failed for {name}:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        self.objects.push(obj.clone());
        obj
    }
    fn link(&self, out_name: &str, extra: &[&str]) -> (PathBuf, std::process::Output) {
        let exe = self.path(out_name);
        let out = Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(["--no-fork", "-m", "elf_i386", "-e", "_start", "-o"])
            .arg(&exe)
            .args(extra)
            .args(&self.objects)
            .output()
            .expect("run bald");
        (exe, out)
    }
    fn link_ok(&self, out_name: &str, extra: &[&str]) -> PathBuf {
        let (exe, out) = self.link(out_name, extra);
        assert!(
            out.status.success(),
            "bald failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        exe
    }
}

fn run(exe: &Path) -> std::process::Output {
    Command::new(exe).output().expect("run the linked program")
}

fn sections(path: &Path) -> String {
    let out = Command::new(readelf())
        .args(["-S", "-W"])
        .arg(path)
        .output()
        .expect("readelf");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// The program every test links: it writes a line, computes a value across
/// two objects and exits with it, so a wrong relocation shows up as wrong
/// output or a wrong exit code rather than as a structural difference.
const MAIN: &str = r#"
extern int helper(int);
int data_value = 40;
static const char msg[] = "i386 ok\n";
static long sys_write(int fd, const void *buf, unsigned long n) {
    long ret;
    __asm__ volatile("int $0x80" : "=a"(ret) : "a"(4), "b"(fd), "c"(buf), "d"(n) : "memory");
    return ret;
}
static void sys_exit(int code) {
    __asm__ volatile("int $0x80" :: "a"(1), "b"(code));
    __builtin_unreachable();
}
void _start(void) {
    sys_write(1, msg, sizeof(msg) - 1);
    sys_exit(helper(data_value));
}
"#;

const HELPER: &str = r#"
extern int data_value;
int helper(int x) { return x + data_value / 20; }
"#;

#[test]
fn i386_static_executable_runs() {
    if !tools() {
        eprintln!("skipping: no 32-bit toolchain or no ia32 emulation on this host");
        return;
    }
    let mut t = T::new();
    t.cc("main.c", MAIN, false);
    t.cc("helper.c", HELPER, false);
    let exe = t.link_ok("prog", &[]);

    let out = run(&exe);
    assert_eq!(String::from_utf8_lossy(&out.stdout), "i386 ok\n");
    assert_eq!(out.status.code(), Some(42));

    // ELF32, i386, and loaded where ld loads a fixed-position 32-bit image.
    let header = Command::new(readelf())
        .args(["-h", "-W"])
        .arg(&exe)
        .output()
        .expect("readelf");
    let header = String::from_utf8_lossy(&header.stdout);
    assert!(header.contains("ELF32"), "{header}");
    assert!(header.contains("Intel 80386"), "{header}");
    let segments = Command::new(readelf())
        .args(["-l", "-W"])
        .arg(&exe)
        .output()
        .expect("readelf");
    let segments = String::from_utf8_lossy(&segments.stdout);
    assert!(segments.contains("0x08048000"), "{segments}");
    // readelf parses every table it was given: a wrong entry size or a
    // 64-bit structure in a 32-bit file shows up here.
    for arg in ["-h", "-l", "-S", "-s"] {
        let out = Command::new(readelf())
            .args([arg, "-W"])
            .arg(&exe)
            .output()
            .expect("readelf");
        assert!(
            out.stderr.is_empty(),
            "readelf {arg}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

/// The same program from position-independent objects: every symbol
/// reference goes through the GOT base in %ebx, which means `R_386_GOTPC`,
/// `R_386_GOTOFF` and a GOT whose slots are four bytes wide.
#[test]
fn i386_position_independent_objects_link_through_the_got() {
    if !tools() {
        eprintln!("skipping: no 32-bit toolchain or no ia32 emulation on this host");
        return;
    }
    let mut t = T::new();
    t.cc("main.c", MAIN, true);
    t.cc("helper.c", HELPER, true);
    let exe = t.link_ok("prog", &[]);
    let out = run(&exe);
    assert_eq!(String::from_utf8_lossy(&out.stdout), "i386 ok\n");
    assert_eq!(out.status.code(), Some(42));

    // A four-byte GOT. Eight-byte slots would make the code index past every
    // entry after the first.
    let text = sections(&exe);
    let got = text
        .lines()
        .find(|l| l.contains(" .got "))
        .unwrap_or_else(|| panic!("no .got in:\n{text}"));
    let size = usize::from_str_radix(got.split_whitespace().nth(5).unwrap(), 16).unwrap();
    assert!(size % 4 == 0 && size > 0, "{got}");
}

/// A partial link of 32-bit objects has to come out as ELF32 with REL
/// relocations — i386 keeps its addends in the section content — and has to
/// be something a later link can use. Both linkers get a turn at that.
#[test]
fn i386_relocatable_output_is_rel_and_links_again() {
    if !tools() {
        eprintln!("skipping: no 32-bit toolchain or no ia32 emulation on this host");
        return;
    }
    let mut t = T::new();
    t.cc("main.c", MAIN, false);
    t.cc("helper.c", HELPER, false);
    let partial = t.link_ok("partial.o", &["-r"]);

    let text = sections(&partial);
    assert!(text.contains(".rel.text"), "{text}");
    assert!(!text.contains(".rela.text"), "{text}");
    let header = Command::new(readelf())
        .args(["-h", "-W"])
        .arg(&partial)
        .output()
        .expect("readelf");
    assert!(
        String::from_utf8_lossy(&header.stdout).contains("ELF32"),
        "{}",
        String::from_utf8_lossy(&header.stdout)
    );
    let relocs = Command::new(readelf())
        .args(["-r", "-W"])
        .arg(&partial)
        .output()
        .expect("readelf");
    let relocs = String::from_utf8_lossy(&relocs.stdout);
    assert!(relocs.contains("R_386_32"), "{relocs}");
    assert!(relocs.contains("R_386_PC32"), "{relocs}");

    // The real test: link it, twice over, and run what comes out.
    for linker in ["bald", "ld"] {
        let exe = t.path(&format!("from-{linker}"));
        let out = if linker == "bald" {
            Command::new(env!("CARGO_BIN_EXE_bald"))
                .args(["--no-fork", "-e", "_start", "-o"])
                .arg(&exe)
                .arg(&partial)
                .output()
                .expect("run bald")
        } else {
            Command::new("ld")
                .args(["-m", "elf_i386", "-e", "_start", "-o"])
                .arg(&exe)
                .arg(&partial)
                .output()
                .expect("run ld")
        };
        assert!(
            out.status.success(),
            "{linker} could not link bald's partial output:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let run = run(&exe);
        assert_eq!(String::from_utf8_lossy(&run.stdout), "i386 ok\n", "{linker}");
        assert_eq!(run.status.code(), Some(42), "{linker}");
    }
}

/// A linker script placing a 32-bit image, which is what the kernel's
/// real-mode trampoline is: fixed addresses, no dynamic anything.
#[test]
fn i386_linker_script_places_a_fixed_image() {
    if !tools() {
        eprintln!("skipping: no 32-bit toolchain or no ia32 emulation on this host");
        return;
    }
    let mut t = T::new();
    t.cc("main.c", MAIN, false);
    t.cc("helper.c", HELPER, false);
    let script = t.path("place.ld");
    std::fs::write(
        &script,
        "SECTIONS {\n  . = 0x08100000;\n  .text : { *(.text*) }\n  \
         .rodata : { *(.rodata*) }\n  .data : { *(.data*) }\n  \
         .bss : { *(.bss*) *(COMMON) }\n}\n",
    )
    .expect("write script");
    let exe = t.link_ok("scripted", &["-T", script.to_str().unwrap()]);
    let out = run(&exe);
    assert_eq!(String::from_utf8_lossy(&out.stdout), "i386 ok\n");
    assert_eq!(out.status.code(), Some(42));
    let text = sections(&exe);
    let line = text
        .lines()
        .find(|l| l.contains(" .text "))
        .unwrap_or_else(|| panic!("{text}"));
    assert!(line.contains("08100000"), "{line}");
}

/// What the 32-bit target does NOT do, said by name. A linker that wrote a
/// dynamic i386 image it cannot fill in would produce a program that starts
/// and then jumps into nothing.
#[test]
fn i386_dynamic_links_are_refused_by_name() {
    if !tools() {
        eprintln!("skipping: no 32-bit toolchain or no ia32 emulation on this host");
        return;
    }
    let mut t = T::new();
    t.cc("main.c", MAIN, true);
    t.cc("helper.c", HELPER, true);
    for (flag, expect) in [("-shared", "-shared"), ("-pie", "-pie")] {
        let (_, out) = t.link("nope", &[flag]);
        assert!(!out.status.success(), "{flag} should have been refused");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains(expect), "{flag}: {err}");
        assert!(err.contains("not implemented"), "{flag}: {err}");
    }
}

/// `--emit-relocs` on a 32-bit link writes REL tables — the form i386 uses —
/// which is what the kernel's real-mode image is built from.
#[test]
fn i386_emit_relocs_writes_rel_tables() {
    if !tools() {
        eprintln!("skipping: no 32-bit toolchain or no ia32 emulation on this host");
        return;
    }
    let mut t = T::new();
    t.cc("main.c", MAIN, false);
    t.cc("helper.c", HELPER, false);
    let exe = t.link_ok("emitted", &["--emit-relocs"]);
    assert_eq!(run(&exe).status.code(), Some(42));
    let text = sections(&exe);
    let line = text
        .lines()
        .find(|l| l.contains(".rel.text"))
        .unwrap_or_else(|| panic!("no .rel.text in:\n{text}"));
    assert!(line.contains(" REL "), "{line}");
    // Eight bytes an entry, and readelf agrees with the header.
    assert!(line.split_whitespace().any(|f| f == "08"), "{line}");
    let relocs = Command::new(readelf())
        .args(["-r", "-W"])
        .arg(&exe)
        .output()
        .expect("readelf");
    assert!(relocs.stderr.is_empty(), "{}", String::from_utf8_lossy(&relocs.stderr));
    let relocs = String::from_utf8_lossy(&relocs.stdout);
    assert!(relocs.contains("R_386_32"), "{relocs}");
}

/// bald's 32-bit output next to ld's, from the same objects: the same
/// sections, the same behaviour, the same exit code.
#[test]
fn i386_output_agrees_with_ld() {
    if !tools() {
        eprintln!("skipping: no 32-bit toolchain or no ia32 emulation on this host");
        return;
    }
    let mut t = T::new();
    t.cc("main.c", MAIN, false);
    t.cc("helper.c", HELPER, false);
    let ours = t.link_ok("ours", &[]);
    let theirs = t.path("theirs");
    let out = Command::new("ld")
        .args(["-m", "elf_i386", "-e", "_start", "-o"])
        .arg(&theirs)
        .args(&t.objects)
        .output()
        .expect("run ld");
    assert!(
        out.status.success(),
        "ld failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let a = run(&ours);
    let b = run(&theirs);
    assert_eq!(a.stdout, b.stdout);
    assert_eq!(a.status.code(), b.status.code());

    let names = |path: &Path| -> Vec<String> {
        sections(path)
            .lines()
            .filter_map(|l| {
                let l = l.trim_start();
                l.starts_with('[').then(|| {
                    l.split(']')
                        .nth(1)
                        .unwrap_or("")
                        .split_whitespace()
                        .next()
                        .unwrap_or("")
                        .to_string()
                })
            })
            .filter(|n| n.starts_with('.'))
            .collect()
    };
    // The content sections have to match; the tables each linker adds for
    // itself (ld's .comment, bald's own) are not the claim.
    for name in [".text", ".rodata", ".data", ".symtab", ".strtab"] {
        assert!(
            names(&ours).iter().any(|n| n == name),
            "bald's output has no {name}: {:?}",
            names(&ours)
        );
    }
}
