//! i386 (ELFCLASS32) tests.
//!
//! Unlike the aarch64 and riscv suites, these RUN: an x86-64 Linux host
//! executes 32-bit binaries, so every test here links a program with bald and
//! checks what it does, not only what it looks like. Where it is useful the
//! same objects are linked with `ld -m elf_i386` and the two are compared.

use std::path::{Path, PathBuf};
use std::process::Command;

use bald_test_support_base::elf_tools::readelf;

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
        assert_eq!(
            String::from_utf8_lossy(&run.stdout),
            "i386 ok\n",
            "{linker}"
        );
        assert_eq!(run.status.code(), Some(42), "{linker}");
    }
}

/// When a local function is represented by a section symbol, merging an
/// earlier .text contribution changes the implicit R_386_32 addend. This is
/// easy to miss because REL carries that addend in .data, not in .rel.data.
#[test]
fn i386_relocatable_rebases_implicit_section_symbol_addends() {
    if !tools() {
        eprintln!("skipping: no 32-bit toolchain or no ia32 emulation on this host");
        return;
    }
    let mut t = T::new();
    t.cc(
        "start.c",
        r#"
extern int (*transform_ptr)(int);
static void sys_exit(int code) {
    __asm__ volatile("int $0x80" :: "a"(1), "b"(code));
    __builtin_unreachable();
}
void _start(void) { sys_exit(transform_ptr(9)); }
"#,
        false,
    );
    t.cc(
        "body.c",
        "static int transform(int x) { return x * 3 + 2; }\n\
         int (*transform_ptr)(int) = transform;\n",
        false,
    );
    let partial = t.link_ok("partial.o", &["-r"]);

    for linker in ["bald", "ld"] {
        let exe = t.path(&format!("rebased-{linker}"));
        let out = if linker == "bald" {
            Command::new(env!("CARGO_BIN_EXE_bald"))
                .args(["--no-fork", "-m", "elf_i386", "-e", "_start", "-o"])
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
        assert_eq!(run(&exe).status.code(), Some(29), "{linker}");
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

/// The 32-bit toolchain's own runtime, if this host has one: `/lib32` plus
/// the gcc 32-bit start files. A dynamic i386 test needs all of it.
fn glibc32() -> Option<(String, String)> {
    let gcc32 = "/usr/lib/gcc/x86_64-linux-gnu/13/32";
    let lib32 = "/usr/lib32";
    (Path::new(gcc32).join("crtbeginS.o").exists()
        && Path::new(lib32).join("Scrt1.o").exists()
        && Path::new("/lib/ld-linux.so.2").exists())
    .then(|| (gcc32.to_string(), lib32.to_string()))
}

/// A dynamic 32-bit executable against the real glibc: PLT, GOT, `.rel.dyn`,
/// `.rel.plt`, a `DT_REL` table the loader reads at startup — and then the
/// program runs and prints.
#[test]
fn i386_dynamic_executable_runs_against_glibc() {
    if !tools() {
        eprintln!("skipping: no 32-bit toolchain or no ia32 emulation on this host");
        return;
    }
    let Some((gcc32, lib32)) = glibc32() else {
        eprintln!("skipping: no 32-bit glibc runtime on this host");
        return;
    };
    let t = T::new();
    let src = t.path("hello.c");
    std::fs::write(
        &src,
        "#include <stdio.h>\n#include <string.h>\n\
         int main(void){ const char *s = \"i386 dynamic\";\n\
         printf(\"%s\\n\", s); return strlen(s) == 12 ? 0 : 1; }\n",
    )
    .expect("write");
    let obj = t.path("hello.o");
    let cc = Command::new("cc")
        .args(["-m32", "-c", "-o"])
        .arg(&obj)
        .arg(&src)
        .output()
        .expect("cc");
    assert!(
        cc.status.success(),
        "{}",
        String::from_utf8_lossy(&cc.stderr)
    );

    for pie in [true, false] {
        let exe = t.path(if pie { "hello-pie" } else { "hello" });
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_bald"));
        cmd.args([
            "--no-fork",
            "-m",
            "elf_i386",
            "--eh-frame-hdr",
            "--hash-style=gnu",
            "-dynamic-linker",
            "/lib/ld-linux.so.2",
            "-z",
            "now",
            "-z",
            "relro",
        ]);
        if pie {
            cmd.arg("-pie");
        }
        let (crt1, begin, end) = if pie {
            ("Scrt1.o", "crtbeginS.o", "crtendS.o")
        } else {
            ("crt1.o", "crtbegin.o", "crtend.o")
        };
        let out = cmd
            .arg("-o")
            .arg(&exe)
            .arg(format!("{lib32}/{crt1}"))
            .arg(format!("{lib32}/crti.o"))
            .arg(format!("{gcc32}/{begin}"))
            .arg(format!("-L{gcc32}"))
            .arg(format!("-L{lib32}"))
            .arg(&obj)
            .args(["-lgcc", "-lgcc_s", "-lc", "-lgcc"])
            .arg(format!("{gcc32}/{end}"))
            .arg(format!("{lib32}/crtn.o"))
            .output()
            .expect("run bald");
        assert!(
            out.status.success(),
            "bald failed ({}):\n{}",
            if pie { "pie" } else { "no-pie" },
            String::from_utf8_lossy(&out.stderr)
        );
        let ran = run(&exe);
        assert_eq!(
            String::from_utf8_lossy(&ran.stdout),
            "i386 dynamic\n",
            "{}",
            if pie { "pie" } else { "no-pie" }
        );
        assert_eq!(ran.status.code(), Some(0));

        // The tables the loader read to get there, in their 32-bit forms.
        let dynamic = Command::new(readelf())
            .args(["-d", "-W"])
            .arg(&exe)
            .output()
            .expect("readelf");
        assert!(
            dynamic.stderr.is_empty(),
            "{}",
            String::from_utf8_lossy(&dynamic.stderr)
        );
        let dynamic = String::from_utf8_lossy(&dynamic.stdout);
        assert!(dynamic.contains("(REL)"), "{dynamic}");
        assert!(dynamic.contains("(RELENT)"), "{dynamic}");
        assert!(dynamic.contains("(PLTREL)"), "{dynamic}");
        assert!(
            dynamic.contains("16 (bytes)"),
            "no 16-byte SYMENT:\n{dynamic}"
        );
    }
}

/// A shared library bald built, linked into a program by the system
/// toolchain and run — and then the same library under a bald-linked
/// program, so both halves of the chain are its own.
#[test]
fn i386_shared_library_is_usable_by_both_linkers() {
    if !tools() {
        eprintln!("skipping: no 32-bit toolchain or no ia32 emulation on this host");
        return;
    }
    let Some((gcc32, lib32)) = glibc32() else {
        eprintln!("skipping: no 32-bit glibc runtime on this host");
        return;
    };
    let t = T::new();
    let libsrc = t.path("lib.c");
    std::fs::write(
        &libsrc,
        "int counter = 5;\n__thread int per_thread = 3;\n\
         int add(int x){ return x + counter; }\n\
         int bump(void){ per_thread += 1; return per_thread; }\n",
    )
    .expect("write");
    let libobj = t.path("lib.o");
    let cc = Command::new("cc")
        .args(["-m32", "-fPIC", "-c", "-o"])
        .arg(&libobj)
        .arg(&libsrc)
        .output()
        .expect("cc");
    assert!(
        cc.status.success(),
        "{}",
        String::from_utf8_lossy(&cc.stderr)
    );
    let lib = t.path("libbald32.so");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args([
            "--no-fork",
            "-m",
            "elf_i386",
            "-shared",
            "-soname",
            "libbald32.so",
            "-o",
        ])
        .arg(&lib)
        .arg(&libobj)
        .arg(format!("-L{lib32}"))
        .arg("-lc")
        .output()
        .expect("run bald");
    assert!(
        out.status.success(),
        "bald failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let usesrc = t.path("use.c");
    std::fs::write(
        &usesrc,
        "#include <stdio.h>\nextern int add(int); extern int bump(void);\n\
         extern __thread int per_thread;\n\
         int main(void){ int a = add(37), b = bump();\n\
         printf(\"%d %d %d\\n\", a, b, per_thread);\n\
         return (a == 42 && b == 4 && per_thread == 4) ? 0 : 1; }\n",
    )
    .expect("write");
    let exe = t.path("use");
    let cc = Command::new("cc")
        .args(["-m32", "-o"])
        .arg(&exe)
        .arg(&usesrc)
        .arg(&lib)
        .arg(format!("-Wl,-rpath,{}", t.dir.path().display()))
        .output()
        .expect("cc");
    assert!(
        cc.status.success(),
        "{}",
        String::from_utf8_lossy(&cc.stderr)
    );
    let ran = run(&exe);
    assert_eq!(String::from_utf8_lossy(&ran.stdout), "42 4 4\n");
    assert_eq!(ran.status.code(), Some(0));

    let useobj = t.path("use.o");
    let cc = Command::new("cc")
        .args(["-m32", "-c", "-o"])
        .arg(&useobj)
        .arg(&usesrc)
        .output()
        .expect("cc");
    assert!(cc.status.success());
    let exe = t.path("use-bald");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args([
            "--no-fork",
            "-m",
            "elf_i386",
            "--eh-frame-hdr",
            "--hash-style=gnu",
            "-dynamic-linker",
            "/lib/ld-linux.so.2",
            "-pie",
            "-z",
            "now",
            "-z",
            "relro",
            "-rpath",
        ])
        .arg(t.dir.path())
        .arg("-o")
        .arg(&exe)
        .arg(format!("{lib32}/Scrt1.o"))
        .arg(format!("{lib32}/crti.o"))
        .arg(format!("{gcc32}/crtbeginS.o"))
        .arg(format!("-L{gcc32}"))
        .arg(format!("-L{lib32}"))
        .arg(&useobj)
        .arg(&lib)
        .args(["-lgcc", "-lgcc_s", "-lc", "-lgcc"])
        .arg(format!("{gcc32}/crtendS.o"))
        .arg(format!("{lib32}/crtn.o"))
        .output()
        .expect("run bald");
    assert!(
        out.status.success(),
        "bald failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let ran = run(&exe);
    assert_eq!(String::from_utf8_lossy(&ran.stdout), "42 4 4\n");
    assert_eq!(ran.status.code(), Some(0));
}

/// REL keeps a dynamic relocation's addend in the word itself, and the
/// loader adds the symbol to it. A word naming a preemptible export must hold
/// only the addend, even when the addend is zero, or the loader counts the
/// symbol twice. The relocation pass and the dynamic writer both store that
/// word, concurrently, so each has to store the addend.
#[test]
fn i386_symbolic_words_in_a_shared_library_hold_only_their_addends() {
    if !tools() {
        eprintln!("skipping: no 32-bit toolchain or no ia32 emulation on this host");
        return;
    }
    let mut t = T::new();
    t.cc(
        "lib.c",
        "int common_var __attribute__((common));\nint bss_var;\nint data_var = 5;\n\
         int array[4];\n\
         int *words[4] = { &common_var, &bss_var, &data_var, &array[2] };\n",
        true,
    );
    let lib = t.link_ok("lib.so", &["-shared"]);
    let at = bald_test_support_base::elf_tools::sym_addr(&lib, "words");
    let bytes = bald_test_support_base::elf_tools::read_at_va(&lib, at, 16);
    let words: Vec<u32> = bytes
        .chunks(4)
        .map(|word| u32::from_le_bytes(word.try_into().unwrap()))
        .collect();
    assert_eq!(words, [0, 0, 0, 8], "in-place addends of `words`");
}

/// Unwinding through a bald-linked 32-bit image: `.eh_frame_hdr`'s search
/// table is what the unwinder reads, and a wrong one produces one frame
/// where there should be several.
#[test]
fn i386_unwinder_walks_the_stack() {
    if !tools() {
        eprintln!("skipping: no 32-bit toolchain or no ia32 emulation on this host");
        return;
    }
    let Some((gcc32, lib32)) = glibc32() else {
        eprintln!("skipping: no 32-bit glibc runtime on this host");
        return;
    };
    let t = T::new();
    let src = t.path("bt.c");
    std::fs::write(
        &src,
        "#include <execinfo.h>\n#include <stdio.h>\n\
         static int level3(void){ void *b[16]; int n = backtrace(b, 16);\n\
         printf(\"frames %d\\n\", n); return n >= 3 ? 0 : 1; }\n\
         static int level2(void){ return level3(); }\n\
         int main(void){ return level2(); }\n",
    )
    .expect("write");
    let obj = t.path("bt.o");
    let cc = Command::new("cc")
        .args(["-m32", "-O0", "-c", "-o"])
        .arg(&obj)
        .arg(&src)
        .output()
        .expect("cc");
    assert!(
        cc.status.success(),
        "{}",
        String::from_utf8_lossy(&cc.stderr)
    );
    let exe = t.path("bt");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args([
            "--no-fork",
            "-m",
            "elf_i386",
            "--eh-frame-hdr",
            "--hash-style=gnu",
            "-dynamic-linker",
            "/lib/ld-linux.so.2",
            "-pie",
            "-z",
            "now",
            "-o",
        ])
        .arg(&exe)
        .arg(format!("{lib32}/Scrt1.o"))
        .arg(format!("{lib32}/crti.o"))
        .arg(format!("{gcc32}/crtbeginS.o"))
        .arg(format!("-L{gcc32}"))
        .arg(format!("-L{lib32}"))
        .arg(&obj)
        .args(["-lgcc", "-lgcc_s", "-lc", "-lgcc"])
        .arg(format!("{gcc32}/crtendS.o"))
        .arg(format!("{lib32}/crtn.o"))
        .output()
        .expect("run bald");
    assert!(
        out.status.success(),
        "bald failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let ran = run(&exe);
    assert_eq!(ran.status.code(), Some(0));
    let text = String::from_utf8_lossy(&ran.stdout);
    let frames: u32 = text
        .trim()
        .rsplit(' ')
        .next()
        .and_then(|n| n.parse().ok())
        .unwrap_or(0);
    assert!(frames >= 3, "{text}");
}

/// IFUNCs on i386: a resolver picked at startup, a `.iplt` stub in the two
/// forms 32-bit x86 needs, and an `R_386_IRELATIVE` record the loader (or,
/// in a static link, glibc's own startup) processes. Both link kinds run.
#[test]
fn i386_ifunc_resolves_at_startup() {
    if !tools() {
        eprintln!("skipping: no 32-bit toolchain or no ia32 emulation on this host");
        return;
    }
    let Some((gcc32, lib32)) = glibc32() else {
        eprintln!("skipping: no 32-bit glibc runtime on this host");
        return;
    };
    let t = T::new();
    let src = t.path("ifunc.c");
    std::fs::write(
        &src,
        "#include <stdio.h>\n         static int impl_a(void){ return 41; }\n         static int impl_b(void){ return 1; }\n         static int flag = 1;\n         static void *resolve_it(void){ return (void *)(flag ? impl_a : impl_b); }\n         int chosen(void) __attribute__((ifunc(\"resolve_it\")));\n         int main(void){ int v = chosen() + 1; printf(\"%d\\n\", v);\n         return v == 42 ? 0 : 1; }\n",
    )
    .expect("write");
    let obj = t.path("ifunc.o");
    let cc = Command::new("cc")
        .args(["-m32", "-c", "-o"])
        .arg(&obj)
        .arg(&src)
        .output()
        .expect("cc");
    if !cc.status.success() {
        eprintln!("note: this compiler cannot build a 32-bit ifunc, skipping");
        return;
    }

    // Dynamic: the loader runs the resolver out of the PLT relocation table.
    let exe = t.path("ifunc-dyn");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args([
            "--no-fork",
            "-m",
            "elf_i386",
            "--eh-frame-hdr",
            "--hash-style=gnu",
            "-dynamic-linker",
            "/lib/ld-linux.so.2",
            "-pie",
            "-z",
            "now",
            "-o",
        ])
        .arg(&exe)
        .arg(format!("{lib32}/Scrt1.o"))
        .arg(format!("{lib32}/crti.o"))
        .arg(format!("{gcc32}/crtbeginS.o"))
        .arg(format!("-L{gcc32}"))
        .arg(format!("-L{lib32}"))
        .arg(&obj)
        .args(["-lgcc", "-lgcc_s", "-lc", "-lgcc"])
        .arg(format!("{gcc32}/crtendS.o"))
        .arg(format!("{lib32}/crtn.o"))
        .output()
        .expect("run bald");
    assert!(
        out.status.success(),
        "bald failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let ran = run(&exe);
    assert_eq!(String::from_utf8_lossy(&ran.stdout), "42\n");
    assert_eq!(ran.status.code(), Some(0));
    let relocs = Command::new(readelf())
        .args(["-r", "-W"])
        .arg(&exe)
        .output()
        .expect("readelf");
    let relocs = String::from_utf8_lossy(&relocs.stdout);
    assert!(relocs.contains("R_386_IRELATIVE"), "{relocs}");
    // In the PLT table, where the loader reads it after the JUMP_SLOTs — a
    // resolver may call through the PLT, and those slots must be live by
    // then.
    let plt_table = relocs
        .split("Relocation section")
        .find(|s| s.contains(".rel.plt"))
        .unwrap_or("");
    assert!(plt_table.contains("R_386_IRELATIVE"), "{relocs}");

    // Static: glibc's startup walks __rel_iplt_start..end itself, and this
    // libc has fourteen of its own records in there too.
    if !Path::new(lib32.as_str()).join("libc.a").exists() {
        eprintln!("note: no 32-bit libc.a, static half skipped");
        return;
    }
    let exe = t.path("ifunc-static");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args([
            "--no-fork",
            "-m",
            "elf_i386",
            "--hash-style=gnu",
            "-static",
            "-o",
        ])
        .arg(&exe)
        .arg(format!("{lib32}/crt1.o"))
        .arg(format!("{lib32}/crti.o"))
        .arg(format!("{gcc32}/crtbeginT.o"))
        .arg(format!("-L{gcc32}"))
        .arg(format!("-L{lib32}"))
        .arg(&obj)
        .args(["--start-group", "-lgcc", "-lgcc_eh", "-lc", "--end-group"])
        .arg(format!("{gcc32}/crtend.o"))
        .arg(format!("{lib32}/crtn.o"))
        .output()
        .expect("run bald");
    assert!(
        out.status.success(),
        "bald failed (static):\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let ran = run(&exe);
    assert_eq!(String::from_utf8_lossy(&ran.stdout), "42\n");
    assert_eq!(ran.status.code(), Some(0));
    let syms = Command::new(readelf())
        .args(["-s", "-W"])
        .arg(&exe)
        .output()
        .expect("readelf");
    let syms = String::from_utf8_lossy(&syms.stdout);
    // The 32-bit spellings, which is what glibc's static startup looks for.
    assert!(syms.contains("__rel_iplt_start"), "{syms}");
    assert!(syms.contains("__rel_iplt_end"), "{syms}");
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

/// A directory whose `ld` is bald, for linking through the compiler driver.
#[cfg(unix)]
fn bald_ld_dir(t: &T) -> PathBuf {
    let dir = t.path("bin");
    std::fs::create_dir_all(&dir).unwrap();
    let _ = std::fs::remove_file(dir.join("ld"));
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_bald"), dir.join("ld")).unwrap();
    dir
}

/// General- and local-dynamic TLS: an executable relaxes both to local-exec
/// (a static one has no `___tls_get_addr` to call), in the `call@PLT` and the
/// `-fno-plt` forms with the GOT base in any register; a shared library keeps
/// them, with local-dynamic offsets counted from the start of its TLS block.
#[test]
#[cfg(unix)]
fn i386_dynamic_tls_models_relax_in_executables_and_count_from_the_block() {
    if !tools() || glibc32().is_none() {
        eprintln!("skipping: needs 32-bit x86 glibc");
        return;
    }
    let t = T::new();
    let bin = bald_ld_dir(&t);
    let program = t.path("tls.c");
    std::fs::write(
        &program,
        r#"
#include <stdio.h>
__thread int gd_var = 5;
static __thread int ld_a = 11, ld_b = 22;
__attribute__((noinline)) int *gd_addr(void) { return &gd_var; }
__attribute__((noinline)) int ld_sum(void) { ld_a++; return ld_a + ld_b; }
int main(void) {
    *gd_addr() += 1;
    int first = ld_sum();
    printf("%d %d\n", gd_var, first);
    return gd_var == 6 && first == 34 && ld_sum() == 35 ? 0 : 1;
}
"#,
    )
    .unwrap();
    for plt in ["-fplt", "-fno-plt"] {
        for mode in ["-static", "-pie"] {
            let exe = t.path("tls");
            let output = Command::new("gcc")
                .arg(format!("-B{}", bin.display()))
                .args([
                    "-m32",
                    "-O1",
                    "-fPIC",
                    "-ftls-model=global-dynamic",
                    plt,
                    mode,
                    "-o",
                ])
                .arg(&exe)
                .arg(&program)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{plt} {mode}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(run(&exe).status.code(), Some(0), "{plt} {mode}");
        }
    }

    let library = t.path("libldtls.so");
    let source = t.path("ldtls.c");
    std::fs::write(
        &source,
        "static __thread int a = 11, b = 22;\nvoid bump(int x) { a += x; b += x; }\nint sum(void) { return a + b; }\n",
    )
    .unwrap();
    let output = Command::new("gcc")
        .arg(format!("-B{}", bin.display()))
        .args([
            "-m32",
            "-O1",
            "-fPIC",
            "-ftls-model=local-dynamic",
            "-shared",
            "-o",
        ])
        .arg(&library)
        .arg(&source)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let main = t.path("main.c");
    std::fs::write(
        &main,
        "int sum(void); void bump(int);\nint main(void) { bump(1); return sum() == 35 ? 0 : 1; }\n",
    )
    .unwrap();
    let exe = t.path("uses-ldtls");
    let status = Command::new("gcc")
        .args(["-m32", "-o"])
        .arg(&exe)
        .arg(&main)
        .arg(&library)
        .arg(format!("-Wl,-rpath,{}", t.path("").display()))
        .status()
        .unwrap();
    assert!(status.success());
    assert_eq!(run(&exe).status.code(), Some(0));
}

/// With enough merged strings the applier takes its merge-first loop; its
/// shortcuts are x86-64 type numbers, and R_386_32 must not be applied as an
/// eight-byte R_X86_64_64 over the word after it.
#[test]
fn i386_absolute_words_into_many_merged_strings_keep_their_neighbours() {
    if !tools() {
        eprintln!("skipping: host cannot build and run 32-bit x86 programs");
        return;
    }
    let t = T::new();
    let mut asm = String::from(".section .rodata.str1.1,\"aMS\",@progbits,1\n");
    for i in 0..70_000 {
        asm.push_str(&format!("s{i}: .asciz \"string-{i}\"\n"));
    }
    asm.push_str(".data\n.globl table\ntable:\n");
    for i in (0..70_000).step_by(7_000) {
        asm.push_str(&format!(".long s{i}\n.long 0x11223344\n"));
    }
    asm.push_str(".text\n.globl _start\n_start:\n movl $1,%eax\n xorl %ebx,%ebx\n int $0x80\n");
    let source = t.path("strings.s");
    std::fs::write(&source, asm).unwrap();
    let object = t.path("strings.o");
    assert!(
        Command::new("as")
            .args(["--32", "-o"])
            .arg(&object)
            .arg(&source)
            .status()
            .unwrap()
            .success()
    );
    let exe = t.path("strings");
    let output = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["-m", "elf_i386", "-o"])
        .arg(&exe)
        .arg(&object)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let data = Command::new("objcopy")
        .args(["-O", "binary", "--only-section=.data"])
        .arg(&exe)
        .arg("/dev/stdout")
        .output()
        .unwrap()
        .stdout;
    let words: Vec<u32> = data
        .chunks_exact(4)
        .map(|w| u32::from_le_bytes(w.try_into().unwrap()))
        .collect();
    assert_eq!(words.len(), 20);
    for pair in words.chunks_exact(2) {
        assert_ne!(pair[0], 0);
        assert_eq!(pair[1], 0x1122_3344);
    }
}
