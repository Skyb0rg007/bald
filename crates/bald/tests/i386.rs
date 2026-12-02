use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::elf_tools::{read_at_va, readelf, readelf_stdout, sym_addr};
use bald_test_support_base::i386;
use bald_test_support_dynamic::preemption::{Reference, Target, check_preemptible_references};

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
        std::fs::write(&src, ".globl _start\n_start:\n movl $1, %eax\n xorl %ebx, %ebx\n int $0x80\n").is_ok()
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
            && i386::run(&dir.path().join("probe")).map(|o| o.status.success()).unwrap_or(false)
    })
}

struct T {
    dir: tempfile::TempDir,
    objects: Vec<PathBuf>,
}

impl T {
    fn new() -> T {
        T { dir: tempfile::tempdir().expect("tempdir"), objects: Vec::new() }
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
            .args(["-m32", "-c", "-ffreestanding", "-fno-asynchronous-unwind-tables", "-fno-stack-protector"])
            .arg(if pic { "-fPIC" } else { "-fno-pic" })
            // R_386_GOT32, not the GOT32X gas emits by default: GNU ld relaxes
            // those to direct addresses, leaving the GOT a PIC test looks for empty.
            .args(pic.then_some("-Wa,-mrelax-relocations=no"))
            .arg("-o")
            .arg(&obj)
            .arg(&src)
            .output()
            .expect("run cc");
        assert!(out.status.success(), "cc -m32 failed for {name}:\n{}", String::from_utf8_lossy(&out.stderr));
        self.objects.push(obj.clone());
        obj
    }
    fn link(&self, out_name: &str, extra: &[&str]) -> (PathBuf, std::process::Output) {
        let exe = self.path(out_name);
        let out = Command::new(bald_test_support_base::bald_bfd_executable())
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
        assert!(out.status.success(), "bald failed:\n{}", String::from_utf8_lossy(&out.stderr));
        exe
    }
}

fn run(exe: &Path) -> std::process::Output {
    i386::run(exe).expect("run the linked program")
}

/// readelf's view of `path`, which must come with no complaint.
fn readelf_clean(args: &[&str], path: &Path) -> String {
    let out = Command::new(readelf()).args(args).arg(path).output().expect("readelf");
    assert!(out.stderr.is_empty(), "readelf {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// `cc -m32` with `flags`, compiling `src` to `obj`.
fn cc32(src: &Path, obj: &Path, flags: &[&str]) -> Output {
    Command::new("cc").arg("-m32").args(flags).args(["-c", "-o"]).arg(obj).arg(src).output().expect("cc")
}

fn object32(src: &Path, obj: &Path, flags: &[&str]) {
    let cc = cc32(src, obj, flags);
    assert!(cc.status.success(), "{}", String::from_utf8_lossy(&cc.stderr));
}

/// Link bald's partial output `partial` into `exe` with bald (given
/// `bald_args` too) or with `ld -m elf_i386`.
fn relink(linker: &str, bald_args: &[&str], partial: &Path, exe: &Path) {
    let mut command = if linker == "bald" {
        let mut bald = Command::new(bald_test_support_base::bald_bfd_executable());
        bald.arg("--no-fork").args(bald_args);
        bald
    } else {
        let mut ld = Command::new("ld");
        ld.args(["-m", "elf_i386"]);
        ld
    };
    let out = command.args(["-e", "_start", "-o"]).arg(exe).arg(partial).output().expect("run the linker");
    assert!(
        out.status.success(),
        "{linker} could not link bald's partial output:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Link `inputs` with bald into a dynamic 32-bit glibc program, the way
/// `gcc -m32` would, with `options` besides.
fn link_glibc32(glibc: &(String, String), exe: &Path, pie: bool, options: &[&str], inputs: &[&Path]) {
    let out = try_link_glibc32(glibc, exe, pie, options, inputs);
    assert!(
        out.status.success(),
        "bald failed ({}):\n{}",
        if pie { "pie" } else { "no-pie" },
        String::from_utf8_lossy(&out.stderr)
    );
}

/// `link_glibc32`, returning bald's output whether or not it succeeded.
fn try_link_glibc32(
    (gcc32, lib32): &(String, String),
    exe: &Path,
    pie: bool,
    options: &[&str],
    inputs: &[&Path],
) -> Output {
    let (crt1, begin, end) =
        if pie { ("Scrt1.o", "crtbeginS.o", "crtendS.o") } else { ("crt1.o", "crtbegin.o", "crtend.o") };
    let (driver, options) = match options {
        ["-flavor", driver, rest @ ..] => (*driver, rest),
        _ => ("ld.bfd", options),
    };
    Command::new(bald_test_support_base::bald_bfd_executable())
        .args(["-flavor", driver])
        .args(["--no-fork", "-m", "elf_i386", "--eh-frame-hdr", "--hash-style=gnu", "-dynamic-linker"])
        .arg(i386::loader())
        .args(if pie { &["-pie"][..] } else { &[] })
        .args(options)
        .arg("-o")
        .arg(exe)
        .arg(format!("{lib32}/{crt1}"))
        .arg(format!("{lib32}/crti.o"))
        .arg(format!("{gcc32}/{begin}"))
        .arg(format!("-L{gcc32}"))
        .arg(format!("-L{lib32}"))
        .args(inputs)
        .args(["-lgcc", "-lgcc_s", "-lc", "-lgcc"])
        .arg(format!("{gcc32}/{end}"))
        .arg(format!("{lib32}/crtn.o"))
        .output()
        .expect("run bald")
}

fn sections(path: &Path) -> String {
    let out = Command::new(readelf()).args(["-S", "-W"]).arg(path).output().expect("readelf");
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

const HELPER: &str = r"
extern int data_value;
int helper(int x) { return x + data_value / 20; }
";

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
    let header = readelf_stdout(&["-h", "-W"], &exe);
    assert!(header.contains("ELF32"), "{header}");
    assert!(header.contains("Intel 80386"), "{header}");
    let segments = readelf_stdout(&["-l", "-W"], &exe);
    assert!(segments.contains("0x08048000"), "{segments}");
    // readelf parses every table it was given: a wrong entry size or a
    // 64-bit structure in a 32-bit file shows up here.
    for arg in ["-h", "-l", "-S", "-s"] {
        readelf_clean(&[arg, "-W"], &exe);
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
    let got = text.lines().find(|l| l.contains(" .got ")).unwrap_or_else(|| panic!("no .got in:\n{text}"));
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
    let header = readelf_stdout(&["-h", "-W"], &partial);
    assert!(header.contains("ELF32"), "{header}");
    let relocs = readelf_stdout(&["-r", "-W"], &partial);
    assert!(relocs.contains("R_386_32"), "{relocs}");
    assert!(relocs.contains("R_386_PC32"), "{relocs}");

    // The real test: link it, twice over, and run what comes out.
    for linker in ["bald", "ld"] {
        let exe = t.path(&format!("from-{linker}"));
        relink(linker, &[], &partial, &exe);
        let run = run(&exe);
        assert_eq!(String::from_utf8_lossy(&run.stdout), "i386 ok\n", "{linker}");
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
        relink(linker, &["-m", "elf_i386"], &partial, &exe);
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
    let line = text.lines().find(|l| l.contains(" .text ")).unwrap_or_else(|| panic!("{text}"));
    assert!(line.contains("08100000"), "{line}");
}

#[test]
fn i386_script_symbols_wrap_to_32_bits() {
    if !tools() {
        eprintln!("skipping: no 32-bit toolchain or no ia32 emulation on this host");
        return;
    }
    // The vDSO's idiom: pages below the image, from `.` at address 0. ld
    // computes in 64 bits and writes the ELF32 value truncated.
    let mut t = T::new();
    t.cc("main.c", MAIN, false);
    t.cc("helper.c", HELPER, false);
    let script = t.path("vvar.ld");
    std::fs::write(
        &script,
        "SECTIONS {\n  vvar_start = . - 4 * (1 << 12);\n  vvar_data = vvar_start + 128;\n  \
         . = 0x08100000;\n  .text : { *(.text*) }\n  .rodata : { *(.rodata*) }\n  \
         .data : { *(.data*) }\n  .bss : { *(.bss*) *(COMMON) }\n}\n",
    )
    .expect("write script");
    let exe = t.link_ok("vvar", &["-T", script.to_str().unwrap()]);
    assert_eq!(sym_addr(&exe, "vvar_start"), 0xffff_c000);
    assert_eq!(sym_addr(&exe, "vvar_data"), 0xffff_c080);
    assert_eq!(run(&exe).status.code(), Some(42));
}

/// The 32-bit runtime: BALD_TEST_I386_GCC and BALD_TEST_I386_LIB name
/// directories containing GCC startup files and glibc, respectively. The
/// existing native paths remain the defaults; dynamic tests need both.
fn glibc32() -> Option<(String, String)> {
    let gcc32 =
        std::env::var("BALD_TEST_I386_GCC").unwrap_or_else(|_| "/usr/lib/gcc/x86_64-linux-gnu/13/32".to_string());
    let lib32 = std::env::var("BALD_TEST_I386_LIB").unwrap_or_else(|_| "/usr/lib32".to_string());
    (Path::new(&gcc32).join("crtbeginS.o").exists()
        && Path::new(&lib32).join("Scrt1.o").exists()
        && i386::loader().exists())
    .then_some((gcc32, lib32))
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
    let Some(glibc) = glibc32() else {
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
    object32(&src, &obj, &[]);

    for pie in [true, false] {
        let exe = t.path(if pie { "hello-pie" } else { "hello" });
        link_glibc32(&glibc, &exe, pie, &["-z", "now", "-z", "relro"], &[&obj]);
        let ran = run(&exe);
        assert_eq!(String::from_utf8_lossy(&ran.stdout), "i386 dynamic\n", "{}", if pie { "pie" } else { "no-pie" });
        assert_eq!(ran.status.code(), Some(0));

        // The tables the loader read to get there, in their 32-bit forms.
        let dynamic = readelf_clean(&["-d", "-W"], &exe);
        assert!(dynamic.contains("(REL)"), "{dynamic}");
        assert!(dynamic.contains("(RELENT)"), "{dynamic}");
        assert!(dynamic.contains("(PLTREL)"), "{dynamic}");
        assert!(dynamic.contains("16 (bytes)"), "no 16-byte SYMENT:\n{dynamic}");
    }
}

/// A non-PIC object's R_386_32 in `.text` needs a text relocation in a PIE:
/// refused under `-z text`, and loaded with DT_TEXTREL under
/// `-z notext`.
#[test]
fn i386_text_relocations_need_z_notext() {
    if !tools() {
        eprintln!("skipping: no 32-bit toolchain or no ia32 emulation on this host");
        return;
    }
    let Some(glibc) = glibc32() else {
        eprintln!("skipping: no 32-bit glibc runtime on this host");
        return;
    };
    let t = T::new();
    let get_src = t.path("get.c");
    std::fs::write(&get_src, "int value = 5; int *get(void) { return &value; }\n").expect("write");
    let get = t.path("get.o");
    object32(&get_src, &get, &["-fno-pic"]);
    let main_src = t.path("main.c");
    std::fs::write(&main_src, "int *get(void); int main(void) { return *get(); }\n").expect("write");
    let main = t.path("main.o");
    object32(&main_src, &main, &["-fPIE"]);

    let exe = t.path("textrel");
    for options in [&["-z", "text"][..], &["-z", "notext", "-z", "text"]] {
        let out = try_link_glibc32(&glibc, &exe, true, options, &[&main, &get]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success()
                && stderr.contains(
                    "relocation R_386_32 cannot be used against symbol `value' in read-only section; recompile with -fPIC, or pass -z notext"
                ),
            "{options:?}: {stderr}"
        );
    }
    link_glibc32(&glibc, &exe, true, &["-z", "notext"], &[&main, &get]);
    assert!(readelf_clean(&["-d", "-W"], &exe).contains("(TEXTREL)"));
    assert_eq!(run(&exe).status.code(), Some(5));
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
    let Some(glibc) = glibc32() else {
        eprintln!("skipping: no 32-bit glibc runtime on this host");
        return;
    };
    let lib32 = &glibc.1;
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
    object32(&libsrc, &libobj, &["-fPIC"]);
    let lib = t.path("libbald32.so");
    let out = Command::new(bald_test_support_base::bald_bfd_executable())
        .args(["--no-fork", "-m", "elf_i386", "-shared", "-soname", "libbald32.so", "-o"])
        .arg(&lib)
        .arg(&libobj)
        .arg(format!("-L{lib32}"))
        .arg("-lc")
        .output()
        .expect("run bald");
    assert!(out.status.success(), "bald failed:\n{}", String::from_utf8_lossy(&out.stderr));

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
    assert!(cc.status.success(), "{}", String::from_utf8_lossy(&cc.stderr));
    let ran = run(&exe);
    assert_eq!(String::from_utf8_lossy(&ran.stdout), "42 4 4\n");
    assert_eq!(ran.status.code(), Some(0));

    let useobj = t.path("use.o");
    object32(&usesrc, &useobj, &[]);
    let exe = t.path("use-bald");
    let rpath = t.dir.path().to_str().unwrap();
    let options = ["-z", "now", "-z", "relro", "-rpath", rpath];
    link_glibc32(&glibc, &exe, true, &options, &[&useobj, &lib]);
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
    let at = sym_addr(&lib, "words");
    let bytes = read_at_va(&lib, at, 16);
    let words: Vec<u32> = bytes.chunks(4).map(|word| u32::from_le_bytes(word.try_into().unwrap())).collect();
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
    let Some(glibc) = glibc32() else {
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
    object32(&src, &obj, &["-O0"]);
    let exe = t.path("bt");
    link_glibc32(&glibc, &exe, true, &["-z", "now"], &[&obj]);
    let ran = run(&exe);
    assert_eq!(ran.status.code(), Some(0));
    let text = String::from_utf8_lossy(&ran.stdout);
    let frames: u32 = text.trim().rsplit(' ').next().and_then(|n| n.parse().ok()).unwrap_or(0);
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
    let Some(glibc) = glibc32() else {
        eprintln!("skipping: no 32-bit glibc runtime on this host");
        return;
    };
    let (gcc32, lib32) = &glibc;
    let t = T::new();
    let src = t.path("ifunc.c");
    std::fs::write(
        &src,
        "#include <stdio.h>\n         static int impl_a(void){ return 41; }\n         static int impl_b(void){ return 1; }\n         static int flag = 1;\n         static void *resolve_it(void){ void *p = (void *)(flag ? impl_a : impl_b); __asm__(\"\" : \"+r\"(p)); return p; }\n         int chosen(void) __attribute__((ifunc(\"resolve_it\")));\n         int main(void){ int v = chosen() + 1; printf(\"%d\\n\", v);\n         return v == 42 ? 0 : 1; }\n",
    )
    .expect("write");
    let obj = t.path("ifunc.o");
    if !cc32(&src, &obj, &[]).status.success() {
        eprintln!("note: this compiler cannot build a 32-bit ifunc, skipping");
        return;
    }

    // Dynamic: the loader runs the resolver out of the PLT relocation table.
    let exe = t.path("ifunc-dyn");
    link_glibc32(&glibc, &exe, true, &["-z", "now"], &[&obj]);
    let ran = run(&exe);
    assert_eq!(String::from_utf8_lossy(&ran.stdout), "42\n");
    assert_eq!(ran.status.code(), Some(0));
    let relocs = readelf_stdout(&["-r", "-W"], &exe);
    assert!(relocs.contains("R_386_IRELATIVE"), "{relocs}");
    // In the PLT table, where the loader reads it after the JUMP_SLOTs — a
    // resolver may call through the PLT, and those slots must be live by
    // then.
    let plt_table = relocs.split("Relocation section").find(|s| s.contains(".rel.plt")).unwrap_or("");
    assert!(plt_table.contains("R_386_IRELATIVE"), "{relocs}");

    // Static: glibc's startup walks __rel_iplt_start..end itself, and this
    // libc has fourteen of its own records in there too.
    if !Path::new(lib32.as_str()).join("libc.a").exists() {
        eprintln!("note: no 32-bit libc.a, static half skipped");
        return;
    }
    let exe = t.path("ifunc-static");
    let out = Command::new(bald_test_support_base::bald_bfd_executable())
        .args(["--no-fork", "-m", "elf_i386", "--hash-style=gnu", "-static", "-o"])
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
    assert!(out.status.success(), "bald failed (static):\n{}", String::from_utf8_lossy(&out.stderr));
    let ran = run(&exe);
    assert_eq!(String::from_utf8_lossy(&ran.stdout), "42\n");
    assert_eq!(ran.status.code(), Some(0));
    let syms = readelf_stdout(&["-s", "-W"], &exe);
    // The 32-bit spellings, which is what glibc's static startup looks for,
    // and only those: the RELA ones stay undefined, as in GNU ld and lld.
    assert!(syms.contains("__rel_iplt_start"), "{syms}");
    assert!(syms.contains("__rel_iplt_end"), "{syms}");
    assert!(!syms.contains("__rela_iplt_"), "{syms}");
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
    assert!(out.status.success(), "ld failed:\n{}", String::from_utf8_lossy(&out.stderr));
    let a = run(&ours);
    let b = run(&theirs);
    assert_eq!(a.stdout, b.stdout);
    assert_eq!(a.status.code(), b.status.code());

    let names = |path: &Path| -> Vec<String> {
        sections(path)
            .lines()
            .filter_map(|l| {
                let l = l.trim_start();
                l.starts_with('[')
                    .then(|| l.split(']').nth(1).unwrap_or("").split_whitespace().next().unwrap_or("").to_string())
            })
            .filter(|n| n.starts_with('.'))
            .collect()
    };
    // The content sections have to match; the tables each linker adds for
    // itself (ld's .comment, bald's own) are not the claim.
    for name in [".text", ".rodata", ".data", ".symtab", ".strtab"] {
        assert!(names(&ours).iter().any(|n| n == name), "bald's output has no {name}: {:?}", names(&ours));
    }
}

/// A directory whose `ld` is bald, for linking through the compiler driver.
#[cfg(unix)]
fn bald_ld_dir(t: &T) -> PathBuf {
    let dir = t.path("bin");
    std::fs::create_dir_all(&dir).unwrap();
    for name in ["ld", "ld.bfd", "ld.lld"] {
        let path = dir.join(name);
        let _ = std::fs::remove_file(&path);
        bald_test_support_lld::stage_elf_linker(bald_test_support_base::bald_executable(), &path).unwrap();
    }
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
                .args(["-m32", "-O1", "-fPIC", "-ftls-model=global-dynamic", plt, mode, "-o"])
                .arg(&exe)
                .arg(&program)
                .output()
                .unwrap();
            assert!(output.status.success(), "{plt} {mode}: {}", String::from_utf8_lossy(&output.stderr));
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
        .args(["-m32", "-O1", "-fPIC", "-ftls-model=local-dynamic", "-shared", "-o"])
        .arg(&library)
        .arg(&source)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let main = t.path("main.c");
    std::fs::write(&main, "int sum(void); void bump(int);\nint main(void) { bump(1); return sum() == 35 ? 0 : 1; }\n")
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

/// TLS descriptors (`-mtls-dialect=gnu2`), as GNU ld and lld link them: an
/// executable relaxes its own thread-local's sequence to local-exec, which
/// must reach the variable local-exec code does, and an import's to
/// initial-exec, through a slot the loader fills with R_386_TLS_TPOFF; a
/// library keeps an R_386_TLS_DESC whose argument, the offset of a
/// thread-local of its own, is the descriptor's second word.
#[test]
fn i386_tls_descriptors_relax_in_executables_and_stay_in_libraries() {
    if !tools() {
        eprintln!("skipping: no 32-bit toolchain or no ia32 emulation on this host");
        return;
    }
    let mut t = T::new();
    let desc = t.path("desc.c");
    std::fs::write(&desc, "extern __thread int x;\nint *desc_addr(void) { return &x; }\n").unwrap();
    let flags = [
        "-O1",
        "-fPIC",
        "-mtls-dialect=gnu2",
        "-ffreestanding",
        "-fno-asynchronous-unwind-tables",
        "-fno-stack-protector",
    ];
    let desc_obj = t.path("desc.o");
    object32(&desc, &desc_obj, &flags);
    t.objects.push(desc_obj.clone());
    // The thread pointer at the end of a block of `area`, with the
    // self-pointer `%gs:0` reads, in the GDT entry %gs selects.
    t.cc(
        "main.c",
        "struct user_desc { unsigned entry, base, limit, flags; };\n\
         __thread int pad[3], x;\n\
         int *desc_addr(void);\n\
         static char area[256] __attribute__((aligned(64)));\n\
         void _start(void) {\n\
           void *tp = area + 192;\n\
           *(void **)tp = tp;\n\
           struct user_desc d = { -1u, (unsigned)tp, 0xfffff, 0x51 };\n\
           int r;\n\
           __asm__ volatile(\"int $0x80\" : \"=a\"(r) : \"a\"(243), \"b\"(&d) : \"memory\");\n\
           int ok = r == 0;\n\
           if (ok) {\n\
             unsigned short sel = d.entry * 8 + 3;\n\
             __asm__ volatile(\"movw %0, %%gs\" :: \"r\"(sel));\n\
             x = 7;\n\
             int *p = desc_addr();\n\
             ok = p == &x && *p == 7 && (char *)p < (char *)tp;\n\
           }\n\
           __asm__ volatile(\"int $0x80\" :: \"a\"(1), \"b\"(ok ? 0 : 1));\n\
           for (;;);\n\
         }\n",
        false,
    );
    let exe = t.link_ok("le", &["-static"]);
    assert_eq!(run(&exe).status.code(), Some(0));

    // A library defining `x` (in `.tbss`, after 12 bytes of `.tdata`, so
    // its offset is not 0) keeps its descriptor, the argument in the second
    // word.
    let def = t.path("def.c");
    std::fs::write(
        &def,
        "__attribute__((visibility(\"hidden\"))) __thread int pad[3] = {1, 2, 3};\n\
         __attribute__((visibility(\"hidden\"))) __thread int x;\n\
         int *desc_addr(void) { return &x; }\n",
    )
    .unwrap();
    let def_obj = t.path("def.o");
    object32(&def, &def_obj, &[&flags[..], &["-ftls-model=global-dynamic"]].concat());
    let library = t.path("libdesc.so");
    let bald = |args: &[&str], out: &Path, inputs: &[&Path]| {
        let output = Command::new(bald_test_support_base::bald_bfd_executable())
            .args(["--no-fork", "-m", "elf_i386"])
            .args(args)
            .arg("-o")
            .arg(out)
            .args(inputs)
            .output()
            .expect("run bald");
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    };
    bald(&["-shared"], &library, &[&def_obj]);
    let records = readelf_clean(&["-rW"], &library);
    let descriptor = records
        .lines()
        .find(|line| line.contains("R_386_TLS_DESC"))
        .unwrap_or_else(|| panic!("no R_386_TLS_DESC:\n{records}"));
    let slot = u64::from_str_radix(descriptor.split_whitespace().next().unwrap(), 16).unwrap();
    assert_eq!(read_at_va(&library, slot + 4, 4), 12u32.to_le_bytes(), "{records}");

    // An executable importing `x` from a library loads its TP offset.
    let import = t.path("import.c");
    std::fs::write(&import, "__thread int x;\n").unwrap();
    let import_obj = t.path("import.o");
    object32(&import, &import_obj, &["-fPIC"]);
    let provider = t.path("libx.so");
    bald(&["-shared", "-soname", "libx.so"], &provider, &[&import_obj]);
    let exe = t.path("ie");
    bald(&["-e", "desc_addr"], &exe, &[&desc_obj, &provider]);
    let records = readelf_clean(&["-rW"], &exe);
    assert!(records.contains("R_386_TLS_TPOFF") && !records.contains("R_386_TLS_DESC"), "{records}");
    let code = Command::new("objdump").arg("-d").arg(&exe).output().unwrap();
    let code = String::from_utf8_lossy(&code.stdout);
    assert!(code.contains("xchg   %ax,%ax") && !code.contains("call   *(%eax)"), "{code}");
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
    assert!(Command::new("as").args(["--32", "-o"]).arg(&object).arg(&source).status().unwrap().success());
    let exe = t.path("strings");
    let output = Command::new(bald_test_support_base::bald_bfd_executable())
        .args(["-m", "elf_i386", "-o"])
        .arg(&exe)
        .arg(&object)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    // Not /dev/stdout: objcopy replaces its output by renaming a temporary
    // file over it, which as root clobbers the /dev/stdout symlink.
    let data_path = t.path("strings.data");
    assert!(
        Command::new("objcopy")
            .args(["-O", "binary", "--only-section=.data"])
            .arg(&exe)
            .arg(&data_path)
            .status()
            .unwrap()
            .success()
    );
    let data = std::fs::read(&data_path).unwrap();
    let words: Vec<u32> = data.as_chunks::<4>().0.iter().map(|w| u32::from_le_bytes(*w)).collect();
    assert_eq!(words.len(), 20);
    for pair in words.as_chunks::<2>().0 {
        assert_ne!(pair[0], 0);
        assert_eq!(pair[1], 0x1122_3344);
    }
}

/// A PC-relative reference, a call or a GOT-relative offset bound to an
/// absolute symbol cannot be carried out in a PIE or a shared library (it
/// would land at the load address plus the value): refused, as GNU ld and
/// lld do. A GOT load, a `--defsym` value and a position-dependent
/// executable are fine.
#[test]
fn i386_pc_relative_references_to_absolute_symbols_are_refused_in_pic_output() {
    if !tools() {
        eprintln!("skipping: no 32-bit toolchain or no ia32 emulation on this host");
        return;
    }
    let source =
        |body: &str| format!(".text\n.globl _start\n_start:\n{body}\nret\n.globl abs1\n.hidden abs1\nabs1 = 0x5000\n");
    for (name, body, rtype) in [
        ("pc32", ".long abs1 - .", "R_386_PC32"),
        ("call", "call abs1", "R_386_PC32"),
        ("plt", "call abs1@PLT", "R_386_PLT32"),
        ("gotoff", "leal abs1@GOTOFF(%ebx), %eax", "R_386_GOTOFF"),
    ] {
        let mut t = T::new();
        t.cc(&format!("{name}.s"), &source(body), false);
        for kind in ["-pie", "-shared"] {
            let (_, out) = t.link("out", &[kind]);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                !out.status.success() && stderr.contains(&format!("{rtype} cannot refer to absolute symbol `abs1`")),
                "{name} {kind}: {stderr}"
            );
        }
        t.link_ok("fixed", &[]);
    }
    let mut t = T::new();
    t.cc("got.s", &source("movl abs1@GOT(%ebx), %eax"), false);
    t.link_ok("got", &["-pie"]);
    let mut t = T::new();
    t.cc("defsym.s", ".text\n.globl _start\n_start:\ncall dabs\n.long dabs - .\nret\n", false);
    t.link_ok("defsym", &["-pie", "--defsym=dabs=0x5000"]);
}

/// In a shared library a narrow PC-relative field or an offset from the GOT
/// cannot reach a symbol the loader may bind elsewhere: no dynamic
/// relocation fills it, so it is refused, as lld does. Calls through the PLT, -Bsymbolic,
/// protected and hidden symbols, and executables keep linking.
#[test]
fn i386_pc_relative_references_to_preemptible_symbols_are_refused_in_shared_libraries() {
    if !tools() {
        eprintln!("skipping: no 32-bit toolchain or no ia32 emulation on this host");
        return;
    }
    let t = T::new();
    let assemble = |src: &Path| {
        let obj = src.with_extension("o");
        let out = Command::new("cc").args(["-m32", "-c", "-o"]).arg(&obj).arg(src).output().expect("run cc");
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        obj
    };
    let target = Target { header: "", ret: "ret", call: "call fn@PLT", assemble: &assemble };
    check_preemptible_references(
        t.dir.path(),
        &target,
        &[
            // An R_386_PC32 is a dynamic record instead (see
            // `i386_shared_library_pc32_to_a_preemptible_symbol_is_a_dynamic_record`);
            // nothing fills a PC16.
            Reference { name: "pc16", body: ".section .data.x, \"aw\"\n.word SYM - .\n.text", rtype: "R_386_PC16" },
            Reference { name: "gotoff", body: "leal SYM@GOTOFF(%ebx), %eax", rtype: "R_386_GOTOFF" },
        ],
    );
}

/// `R_386_SIZE32` is the symbol's size (GNU ld; lld 23 has no i386 SIZE32),
/// a dynamic record of its own type when the loader binds the symbol. And
/// `R_386_GOT32` without a base register (`movl foo@GOT, %eax`, non-PIC
/// code) is the slot's absolute address, which a PIC image refuses, as lld
/// and GNU ld both do.
#[test]
fn i386_size32_and_got32_without_a_base_register_run_like_ld() {
    if !tools() {
        eprintln!("skipping: no 32-bit toolchain or no ia32 emulation on this host");
        return;
    }
    let Some(glibc) = glibc32() else {
        eprintln!("skipping: no 32-bit glibc runtime on this host");
        return;
    };
    let t = T::new();
    let write = |name: &str, source: &str| {
        let path = t.path(name);
        std::fs::write(&path, source).expect("write");
        let obj = path.with_extension("o");
        object32(&path, &obj, &["-Wa,-mrelax-relocations=no"]);
        obj
    };
    // The library sizes its own preemptible `libobj`, which the program
    // interposes with a bigger definition.
    let libobj = write(
        "lib.s",
        ".data\n.globl dsovar\n.type dsovar,@object\n.size dsovar, 24\ndsovar: .zero 24\n\
         .globl libobj\n.type libobj,@object\n.size libobj, 8\nlibobj: .zero 8\n\
         sz: .long libobj@SIZE+1\n\
         .text\n.globl lib_size\n.type lib_size,@function\nlib_size:\ncall 1f\n1: popl %ecx\nmovl sz-1b(%ecx), %eax\nret\n",
    );
    let lib = t.path("libsz32.so");
    let out = Command::new(bald_test_support_base::bald_bfd_executable())
        .args(["-flavor", "ld.bfd", "--no-fork", "-m", "elf_i386", "-shared", "-soname", "libsz32.so", "-o"])
        .arg(&lib)
        .arg(&libobj)
        .output()
        .expect("run bald");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let library_records = readelf_clean(&["-r", "-W"], &lib);
    assert_eq!(library_records.matches("R_386_SIZE32").count(), 1, "{library_records}");
    assert!(
        library_records.lines().any(|line| line.contains("R_386_SIZE32") && line.ends_with("libobj")),
        "{library_records}"
    );
    let main = write(
        "main.s",
        ".data\n.globl exe_obj\n.type exe_obj,@object\n.size exe_obj, 40\nexe_obj: .zero 40\n\
         .globl libobj\n.type libobj,@object\n.size libobj, 32\nlibobj: .zero 32\n\
         .globl sizes32\nsizes32: .long exe_obj@SIZE, exe_obj@SIZE-1, dsovar@SIZE, dsovar@SIZE+2\n\
         .text\n.globl got_abs, got_based, got_dso\n\
         got_abs: movl exe_obj@GOT, %eax\nret\n\
         got_based: call 2f\n2: popl %ecx\naddl $_GLOBAL_OFFSET_TABLE_+[.-2b], %ecx\n\
         movl exe_obj@GOT(%ecx), %eax\nret\n\
         got_dso: movl dsovar@GOT, %eax\nret\n",
    );
    let check = t.path("check.c");
    std::fs::write(
        &check,
        "#include <stdio.h>\nextern int sizes32[]; extern char exe_obj[], dsovar[];\n\
         void *got_abs(void); void *got_based(void); void *got_dso(void); int lib_size(void);\n\
         int main(void) { printf(\"%d %d %d %d %d %d %d %d\\n\", sizes32[0], sizes32[1],\n\
         sizes32[2], sizes32[3], lib_size(), got_abs() == exe_obj,\n\
         got_based() == exe_obj, got_dso() == dsovar); return 0; }\n",
    )
    .expect("write");
    let checkobj = t.path("check.o");
    object32(&check, &checkobj, &["-fno-pic"]);
    let rpath = t.dir.path().to_str().unwrap();
    let expected = "40 39 24 26 33 1 1 1\n";
    let exe = t.path("check");
    link_glibc32(&glibc, &exe, false, &["-flavor", "ld.bfd", "-rpath", rpath], &[&checkobj, &main, &lib]);
    let ran = run(&exe);
    assert_eq!(String::from_utf8_lossy(&ran.stdout), expected, "bald");
    // A copy gives dsovar an executable-owned definition of size 24. GNU
    // resolves its SIZE32 fields now; the library's preemptible libobj field
    // above stays dynamic and must read the executable's larger size at run time.
    let check_copy = |image: &Path| {
        let records = readelf_clean(&["-r", "-W"], image);
        assert!(!records.contains("R_386_SIZE32"), "{records}");
        assert_eq!(
            records.lines().filter(|line| line.contains("R_386_COPY") && line.ends_with("dsovar")).count(),
            1,
            "{records}"
        );
        let symbols = readelf_clean(&["--dyn-syms", "-W"], image);
        let copied_size = symbols
            .lines()
            .find(|line| line.split_whitespace().last() == Some("dsovar"))
            .and_then(|line| line.split_whitespace().nth(2)?.parse::<u64>().ok());
        assert_eq!(copied_size, Some(24), "{symbols}");
        assert_eq!(
            read_at_va(image, sym_addr(image, "sizes32"), 16),
            [40u32, 39, 24, 26].map(u32::to_le_bytes).concat()
        );
    };
    check_copy(&exe);
    let ld_exe = t.path("check-ld");
    let cc = Command::new("cc")
        .args(["-m32", "-no-pie", "-o"])
        .arg(&ld_exe)
        .arg(&checkobj)
        .arg(&main)
        .arg(&lib)
        .arg(format!("-Wl,-rpath,{rpath}"))
        .output()
        .expect("cc");
    assert!(cc.status.success(), "{}", String::from_utf8_lossy(&cc.stderr));
    assert_eq!(String::from_utf8_lossy(&run(&ld_exe).stdout), expected, "ld");
    check_copy(&ld_exe);

    // No absolute slot address in a PIC image.
    for kind in ["-pie", "-shared"] {
        let out = Command::new(bald_test_support_base::bald_bfd_executable())
            .args(["-flavor", "ld.bfd", "--no-fork", "-m", "elf_i386", kind, "-o"])
            .arg(t.path("pic"))
            .arg(&main)
            .arg(&lib)
            .output()
            .expect("run bald");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success() && stderr.contains("R_386_GOT32X against `exe_obj` without a base register"),
            "{kind}: {stderr}"
        );
    }
}

/// Compile and link `source` with `driver` (gcc or g++) and bald as its
/// `ld`, `-m32` and `options` besides; `None` when the compiler cannot
/// build it (no 32-bit C++ runtime, say).
#[cfg(unix)]
fn driver_with_bald(
    t: &T,
    driver: &str,
    name: &str,
    source: &str,
    options: &[&str],
    inputs: &[&Path],
) -> Option<PathBuf> {
    let bin = bald_ld_dir(t);
    let src = t.path(name);
    std::fs::write(&src, source).expect("write source");
    let exe = src.with_extension(format!("{}.out", options.join("").replace(['-', ','], "")));
    // Compile alone first: only a link failure is bald's.
    let obj = exe.with_extension("o");
    let compiled =
        Command::new(driver).arg("-m32").args(options).arg("-c").arg("-o").arg(&obj).arg(&src).output().ok()?;
    if !compiled.status.success() {
        return None;
    }
    let out = Command::new(driver)
        .arg(format!("-B{}", bin.display()))
        .args(["-m32", "-fuse-ld=bfd"])
        .args(options)
        .arg("-o")
        .arg(&exe)
        .arg(&obj)
        .args(inputs)
        .arg(format!("-Wl,-rpath,{}", t.dir.path().display()))
        .output()
        .expect("run the compiler driver");
    assert!(out.status.success(), "{driver} {options:?}: {}", String::from_utf8_lossy(&out.stderr));
    Some(exe)
}

/// An absolute word naming a library function: in a PIE the loader binds
/// it by name (R_386_32), since a PLT entry there jumps through %ebx and no
/// other module could call it, and so does an executable's writable data,
/// which keeps a protected function's address the library's own. libc
/// calls back through each pointer (qsort, atexit).
#[test]
#[cfg(unix)]
fn i386_pointers_to_library_functions_are_bound_by_the_loader() {
    if !tools() || glibc32().is_none() {
        eprintln!("skipping: needs 32-bit x86 glibc");
        return;
    }
    let t = T::new();
    let program = r#"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pwd.h>
static int (*cmp)(const void *, const void *) = (int (*)(const void *, const void *))strcmp;
void (*ep)(void) = endpwent;
int main(void) {
    char a[3][4] = {"cc", "aa", "bb"};
    qsort(a, 3, 4, cmp);
    atexit(ep);
    printf("%s %s %s\n", a[0], a[1], a[2]);
    return 0;
}
"#;
    for options in [&["-O1", "-pie", "-fPIE"][..], &["-O1", "-no-pie", "-fno-pie"]] {
        let exe = driver_with_bald(&t, "gcc", "callback.c", program, options, &[]).expect("cc -m32");
        let ran = run(&exe);
        assert_eq!(
            (String::from_utf8_lossy(&ran.stdout).as_ref(), ran.status.code()),
            ("aa bb cc\n", Some(0)),
            "{options:?}"
        );
        let records = readelf_clean(&["-r", "-W"], &exe);
        assert!(
            records.lines().any(|line| line.contains("R_386_32") && line.contains("endpwent")),
            "{options:?}: {records}"
        );
    }

    // A protected function's address, taken in an executable's data.
    let lib = t.path("libprot.so");
    let src = t.path("prot.c");
    std::fs::write(
        &src,
        "__attribute__((visibility(\"protected\"))) int pfun(void) { return 42; }\n\
         void *lib_addr(void) { return (void *)pfun; }\n",
    )
    .expect("write");
    let cc =
        Command::new("cc").args(["-m32", "-O1", "-fPIC", "-shared", "-o"]).arg(&lib).arg(&src).output().expect("cc");
    assert!(cc.status.success(), "{}", String::from_utf8_lossy(&cc.stderr));
    let exe = driver_with_bald(
        &t,
        "gcc",
        "protmain.c",
        "#include <stdio.h>\nint pfun(void); void *lib_addr(void);\nvoid *ptr = (void *)pfun;\n\
         int main(void) { printf(\"%d\\n\", ptr == lib_addr()); return 0; }\n",
        &["-no-pie", "-fno-pie"],
        &[&lib],
    )
    .expect("cc -m32");
    assert_eq!(String::from_utf8_lossy(&run(&exe).stdout), "1\n");
    // A PIE that also calls it has a PLT entry for it, which is not its
    // address: the word holds only its addend (REL), for the loader.
    let exe = driver_with_bald(
        &t,
        "gcc",
        "protcall.c",
        "#include <stdio.h>\nint pfun(void); void *lib_addr(void);\nvoid *ptr = (void *)pfun;\n\
         int main(void) { printf(\"%d %d\\n\", ptr == lib_addr(), pfun()); return 0; }\n",
        &["-O1", "-pie", "-fPIE"],
        &[&lib],
    )
    .expect("cc -m32");
    assert_eq!(String::from_utf8_lossy(&run(&exe).stdout), "1 42\n");
}

/// A C++ throw finds its handler only if the unwinder can call the
/// personality routine: a PIE reaches it through `DW.ref`'s absolute word,
/// which must hold libstdc++'s own address, and a non-PIC object names it
/// with an absolute word in `.eh_frame`, which needs the executable's
/// canonical address for the import.
#[test]
#[cfg(unix)]
fn i386_cxx_exceptions_reach_their_handlers() {
    if !tools() || glibc32().is_none() {
        eprintln!("skipping: needs 32-bit x86 glibc");
        return;
    }
    let t = T::new();
    let program = r#"
extern "C" int printf(const char *, ...);
struct E { int v; };
__attribute__((noinline)) void thrower(int x) { throw E{x}; }
int main() {
    try { thrower(7); } catch (E &e) { printf("caught %d\n", e.v); return 0; }
    return 1;
}
"#;
    for options in [&["-O1", "-pie", "-fPIE"][..], &["-O1", "-no-pie", "-fno-pie"], &["-O2", "-no-pie", "-fno-pie"]] {
        let Some(exe) = driver_with_bald(&t, "g++", "throw.cc", program, options, &[]) else {
            eprintln!("skipping: no 32-bit C++ compiler on this host");
            return;
        };
        let ran = run(&exe);
        assert_eq!(
            (String::from_utf8_lossy(&ran.stdout).as_ref(), ran.status.code()),
            ("caught 7\n", Some(0)),
            "{options:?}"
        );
    }
}

/// A debug section's PC-relative words need nothing from the link, even to
/// an absolute or an undefined weak symbol in a PIC image: they get ld's
/// values, and no refusal.
#[test]
fn i386_debug_sections_take_pc_relative_words_in_pic_output() {
    if !tools() {
        eprintln!("skipping: no 32-bit toolchain or no ia32 emulation on this host");
        return;
    }
    let t = T::new();
    let src = t.path("debug.s");
    std::fs::write(
        &src,
        ".text\n.globl f\n.type f,@function\nf: ret\n.data\n.globl gdat\ngdat: .long 0\n\
         .section .debug_info,\"\",@progbits\n\
         .long gdat - .\n.long absym - .\n.long f - .\n.long wundef - .\n\
         .weak wundef\n.globl absym\n.set absym, 0x1234\n",
    )
    .expect("write");
    let obj = t.path("debug.o");
    object32(&src, &obj, &[]);
    for kind in ["-pie", "-shared"] {
        let bald = t.path(&format!("bald{kind}"));
        let out = Command::new(bald_test_support_base::bald_bfd_executable())
            .args(["--no-fork", "-m", "elf_i386", kind, "-e", "f", "-o"])
            .arg(&bald)
            .arg(&obj)
            .output()
            .expect("run bald");
        assert!(out.status.success(), "{kind}: {}", String::from_utf8_lossy(&out.stderr));
        let ld = t.path(&format!("ld{kind}"));
        let status =
            Command::new("ld").args(["-m", "elf_i386", kind, "-e", "f", "-o"]).arg(&ld).arg(&obj).status().expect("ld");
        assert!(status.success());
        let words = |path: &Path| readelf_clean(&["-x", ".debug_info"], path);
        assert_eq!(words(&bald), words(&ld), "{kind}");
    }
}

/// A library's `call interp@PLT` to its own default-visibility export goes
/// through the PLT, so the program's definition interposes it; under
/// -Bsymbolic it binds to the library's.
#[test]
#[cfg(unix)]
fn i386_calls_to_preemptible_exports_go_through_the_plt() {
    if !tools() || glibc32().is_none() {
        eprintln!("skipping: needs 32-bit x86 glibc");
        return;
    }
    let t = T::new();
    let src = t.path("interp.c");
    std::fs::write(&src, "int interp(void) { return 1; }\nint callinterp(void) { return interp(); }\n").expect("write");
    let obj = t.path("interp.o");
    object32(&src, &obj, &["-O1", "-fPIC"]);
    for (options, expected) in [(&[][..], 2), (&["-Bsymbolic"][..], 1)] {
        let lib = t.path("libinterp.so");
        let out = Command::new(bald_test_support_base::bald_bfd_executable())
            .args(["--no-fork", "-m", "elf_i386", "-shared", "-o"])
            .arg(&lib)
            .args(options)
            .arg(&obj)
            .output()
            .expect("run bald");
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let exe = driver_with_bald(
            &t,
            "gcc",
            "interpmain.c",
            "int interp(void) { return 2; }\nint callinterp(void);\n\
             int main(void) { return callinterp(); }\n",
            &["-O1"],
            &[&lib],
        )
        .expect("cc -m32");
        assert_eq!(run(&exe).status.code(), Some(expected), "{options:?}");
    }
}

/// Each TLS form gives the code the offset the way it uses it: `@ntpoff`
/// negative and `@tpoff` positive (local-exec), a `@gottpoff` slot negated
/// and a `@gotntpoff` one not (initial-exec, R_386_TLS_TPOFF32 and
/// R_386_TLS_TPOFF in a library). An executable relaxes `@indntpoff`, an
/// absolute slot address, to local-exec, and the base-register GD form with
/// its `nop` as GNU ld does. Bald's LLD personality rejects both absolute
/// forms by default; GNU permits the initial-exec form with text relocations.
#[test]
#[cfg(unix)]
fn i386_tls_offsets_take_the_sign_the_code_expects() {
    if !tools() || glibc32().is_none() {
        eprintln!("skipping: needs 32-bit x86 glibc");
        return;
    }
    let t = T::new();
    let programs = [("offsets.s", TLS_OFFSETS), ("indntpoff.s", TLS_INDNTPOFF), ("gdbase.s", TLS_GD_BASE)];
    for (name, source) in programs {
        for mode in ["-pie", "-no-pie", "-static"] {
            let exe = driver_with_bald(&t, "gcc", name, source, &[mode], &[]).expect("cc -m32");
            assert_eq!(run(&exe).status.code(), Some(0), "{name} {mode}");
        }
    }

    // A library's own thread-local, through both initial-exec slots.
    let src = t.path("ielib.s");
    std::fs::write(&src, TLS_LIBRARY_IE).expect("write");
    let obj = t.path("ielib.o");
    object32(&src, &obj, &[]);
    let lib = t.path("libie.so");
    shared32(&lib, &obj);
    let records = readelf_clean(&["-r", "-W"], &lib);
    assert!(records.contains("R_386_TLS_TPOFF32"), "{records}");
    let exe = driver_with_bald(
        &t,
        "gcc",
        "iemain.c",
        "int getx(void);\nint main(void) { return getx() == 42 ? 0 : 1; }\n",
        &[],
        &[&lib],
    )
    .expect("cc -m32");
    assert_eq!(run(&exe).status.code(), Some(0));

    for (name, source, message) in [
        (
            "le.s",
            ".section .tdata,\"awT\",@progbits\n.globl tv\ntv: .long 77\n\
             .text\n.globl getle\ngetle: movl %gs:tv@ntpoff, %eax\nret\n",
            "R_386_TLS_LE against `tv` cannot be used with -shared",
        ),
        ("ie.s", TLS_INDNTPOFF, "R_386_TLS_IE against `tz` cannot be used in a position-independent output"),
    ] {
        let src = t.path(name);
        std::fs::write(&src, source).expect("write");
        let obj = src.with_extension("o");
        object32(&src, &obj, &[]);
        let out = Command::new(bald_test_support_base::bald_bfd_executable())
            .args(["-flavor", "ld.lld", "--no-fork", "-m", "elf_i386", "-shared", "-o"])
            .arg(t.path("refused.so"))
            .arg(&obj)
            .output()
            .expect("run bald");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success() && stderr.contains(message), "{name}: {stderr}");
    }
    // GNU permits this absolute initial-exec slot address with a text
    // relocation, while -z text must still reject the same input.
    let src = t.path("gnu-ie.s");
    std::fs::write(&src, TLS_INDNTPOFF.replace("main", "getie")).expect("write");
    let obj = src.with_extension("o");
    object32(&src, &obj, &[]);
    let lib = t.path("libgnu-ie.so");
    for options in [&[][..], &["-z", "notext"], &["-z", "text"]] {
        let out = Command::new(bald_test_support_base::bald_bfd_executable())
            .args(["-flavor", "ld.bfd", "--no-fork", "-m", "elf_i386", "-shared", "-o"])
            .arg(&lib)
            .args(options)
            .arg(&obj)
            .output()
            .expect("run bald");
        let stderr = String::from_utf8_lossy(&out.stderr);
        if options == ["-z", "text"] {
            assert!(
                !out.status.success() && stderr.contains("R_386_TLS_IE") && stderr.contains("read-only section"),
                "{stderr}"
            );
            continue;
        }
        assert!(out.status.success(), "{stderr}");
        let dynamic = readelf_clean(&["-d", "-W"], &lib);
        assert!(dynamic.contains("(TEXTREL)") && dynamic.contains("STATIC_TLS"), "{dynamic}");
        let records = readelf_clean(&["-r", "-W"], &lib);
        assert_eq!(records.matches("R_386_RELATIVE").count(), 1, "{records}");
        assert_eq!(records.matches("R_386_TLS_TPOFF ").count(), 1, "{records}");
        assert!(records.lines().any(|line| line.contains("R_386_TLS_TPOFF") && line.ends_with("tz")), "{records}");
        for interpose in [false, true] {
            let definition = if interpose { "__thread int tz = 47;" } else { "" };
            let expected = if interpose { 16 } else { 0 };
            let main =
                format!("{definition} int getie(void); int main(void) {{ return getie() == {expected} ? 0 : 1; }}\n");
            let exe = driver_with_bald(&t, "gcc", "gnu-ie-main.c", &main, &["-fuse-ld=bfd"], &[&lib]).expect("cc -m32");
            assert_eq!(run(&exe).status.code(), Some(0), "{options:?}, interpose={interpose}");
        }
    }
}

/// Stores 7 with `@ntpoff` and reads it back with `@tpoff` and `@gottpoff`,
/// then reads a local with `@gotntpoff`; exits with the failing check.
#[cfg(unix)]
const TLS_OFFSETS: &str = r#"
	.section .tbss,"awT",@nobits
	.globl x
	.align 4
x:	.zero 4
	.section .tdata,"awT",@progbits
	.align 4
y:	.long 0x1234
	.text
	.globl main
	.type main,@function
main:
	pushl %ebx
	call 1f
1:	popl %ebx
	addl $_GLOBAL_OFFSET_TABLE_+[.-1b], %ebx
	# store 7 via LE (ntpoff)
	movl $7, %gs:x@ntpoff
	# read via LE_32 (@tpoff): addr = tp - tpoff
	movl %gs:0, %eax
	subl $x@tpoff, %eax
	movl (%eax), %ecx
	cmpl $7, %ecx
	jne bad1
	# read via IE_32 (@gottpoff): addr = tp - GOT[x]
	movl %gs:0, %eax
	subl x@gottpoff(%ebx), %eax
	movl (%eax), %ecx
	cmpl $7, %ecx
	jne bad2
	# read y via gotntpoff
	movl y@gotntpoff(%ebx), %eax
	movl %gs:(%eax), %ecx
	cmpl $0x1234, %ecx
	jne bad3
	xorl %eax,%eax
	popl %ebx
	ret
bad1: movl $1,%eax; popl %ebx; ret
bad2: movl $2,%eax; popl %ebx; ret
bad3: movl $3,%eax; popl %ebx; ret
	.section .note.GNU-stack,"",@progbits
"#;

/// Reads a thread-local through its `@indntpoff` slot address.
#[cfg(unix)]
const TLS_INDNTPOFF: &str = r#"
	.section .tdata,"awT",@progbits
	.globl tz
	.align 4
tz: .long 31
	.text
	.globl main
	.type main,@function
main:
	movl tz@indntpoff, %eax
	movl %gs:(%eax), %eax
	subl $31, %eax
	ret
	.section .note.GNU-stack,"",@progbits
"#;

/// The base-register general-dynamic form (`leal x@tlsgd(%ebx)`, the call
/// and a `nop`) and a local-dynamic one.
#[cfg(unix)]
const TLS_GD_BASE: &str = r#"
	.section .tdata,"awT",@progbits
	.globl tx
	.align 4
tx: .long 55
ty: .long 66
	.text
	.globl main
	.type main,@function
main:
	pushl %ebx
	pushl %esi
	subl $8,%esp
	call 1f
1:	popl %ebx
	addl $_GLOBAL_OFFSET_TABLE_+[.-1b], %ebx
	leal tx@tlsgd(%ebx), %eax
	call ___tls_get_addr@PLT
	nop
	movl (%eax), %esi
	leal ty@tlsldm(%ebx), %eax
	call ___tls_get_addr@PLT
	movl ty@dtpoff(%eax), %eax
	addl %esi, %eax
	subl $121, %eax
	addl $8,%esp
	popl %esi
	popl %ebx
	ret
	.section .note.GNU-stack,"",@progbits
"#;

/// A library reading its own thread-local through a `@gottpoff` slot and a
/// `@gotntpoff` one: 42 if they agree.
#[cfg(unix)]
const TLS_LIBRARY_IE: &str = r#"
	.section .tdata,"awT",@progbits
	.align 4
	.zero 8
loc: .long 42
	.text
	.globl getx
	.type getx,@function
getx:
	pushl %ebx
	call 1f
1:	popl %ebx
	addl $_GLOBAL_OFFSET_TABLE_+[.-1b], %ebx
	movl %gs:0, %eax
	subl loc@gottpoff(%ebx), %eax
	movl (%eax), %eax
	movl loc@gotntpoff(%ebx), %ecx
	cmpl %gs:(%ecx), %eax
	je 2f
	movl $0, %eax
2:	popl %ebx
	ret
	.section .note.GNU-stack,"",@progbits
"#;

/// i386 addresses wrap at 4 GiB, so a PC-relative call reaches anywhere:
/// a displacement past 2 GiB either way is no overflow, as with GNU ld.
#[test]
fn i386_pc_relative_calls_wrap_around_the_address_space() {
    if !tools() {
        eprintln!("skipping: no 32-bit toolchain or no ia32 emulation on this host");
        return;
    }
    let t = T::new();
    let src = t.path("far.s");
    std::fs::write(
        &src,
        ".text\n.globl _start\n_start: call farfn\nmovl $1, %eax\nxorl %ebx, %ebx\nint $0x80\n\
         .section .far,\"ax\",@progbits\n.globl farfn\nfarfn: ret\n\
         .section .note.GNU-stack,\"\",@progbits\n",
    )
    .expect("write");
    let obj = t.path("far.o");
    object32(&src, &obj, &[]);
    for layout in [&["--section-start=.far=0xf0000000"][..], &["-Ttext=0xf0000000", "--section-start=.far=0x08049000"]]
    {
        let bald = t.path("far-bald");
        let out = Command::new(bald_test_support_base::bald_bfd_executable())
            .args(["--no-fork", "-m", "elf_i386", "-o"])
            .arg(&bald)
            .args(layout)
            .arg(&obj)
            .output()
            .expect("run bald");
        assert!(out.status.success(), "{layout:?}: {}", String::from_utf8_lossy(&out.stderr));
        let ld = t.path("far-ld");
        let status =
            Command::new("ld").args(["-m", "elf_i386", "-o"]).arg(&ld).args(layout).arg(&obj).status().expect("ld");
        assert!(status.success());
        assert_eq!(sym_addr(&bald, "farfn"), sym_addr(&ld, "farfn"), "{layout:?}");
        // Each call lands on farfn, its displacement taken mod 2^32.
        for path in [&bald, &ld] {
            let start = sym_addr(path, "_start");
            let call = read_at_va(path, start, 5);
            let displacement = u32::from_le_bytes(call[1..5].try_into().unwrap());
            let target = (start as u32).wrapping_add(5).wrapping_add(displacement);
            assert_eq!(u64::from(target), sym_addr(path, "farfn"), "{layout:?}");
        }
    }
    let exe = t.path("far-bald");
    let out = Command::new(bald_test_support_base::bald_bfd_executable())
        .args(["--no-fork", "-m", "elf_i386", "--section-start=.far=0xf0000000", "-o"])
        .arg(&exe)
        .arg(&obj)
        .output()
        .expect("run bald");
    assert!(out.status.success());
    assert_eq!(run(&exe).status.code(), Some(0));
}

/// `--defsym x=-4` is 0xfffffffc in an ELF32 output, as with ld: the value
/// computed in 64 bits, written truncated, in the symbol and in a word.
#[test]
fn i386_negative_defsym_wraps_to_32_bits() {
    if !tools() {
        eprintln!("skipping: no 32-bit toolchain or no ia32 emulation on this host");
        return;
    }
    let t = T::new();
    let src = t.path("defsym.s");
    std::fs::write(&src, ".globl _start\n_start: ret\n.data\n.globl word\nword: .long x\n").expect("write");
    let obj = t.path("defsym.o");
    object32(&src, &obj, &[]);
    let exe = t.path("defsym");
    let out = Command::new(bald_test_support_base::bald_bfd_executable())
        .args(["--no-fork", "-m", "elf_i386", "--defsym", "x=-4", "-o"])
        .arg(&exe)
        .arg(&obj)
        .output()
        .expect("run bald");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(sym_addr(&exe, "x"), 0xffff_fffc);
    assert_eq!(read_at_va(&exe, sym_addr(&exe, "word"), 4), [0xfc, 0xff, 0xff, 0xff]);
}

/// A PIC image's pointer to its own IFUNC, in data or in a GOT slot, is the
/// resolver's answer (R_386_IRELATIVE), as with GNU ld: the canonical
/// `.iplt` stub jumps through %ebx, so another module's caller, handed the
/// pointer, would crash. Pointers taken both ways compare equal.
#[test]
#[cfg(unix)]
fn i386_pointers_to_ifuncs_in_pic_output_hold_the_resolved_function() {
    if !tools() || glibc32().is_none() {
        eprintln!("skipping: needs 32-bit x86 glibc");
        return;
    }
    let t = T::new();
    // The caller in another module, built by the system toolchain: it does
    // not set up %ebx before calling through the pointer.
    let callee = t.path("callit.c");
    std::fs::write(
        &callee,
        "int counter;\nint callit(int (*f)(int), int x) { counter++; int r = f(x); counter++; return r; }\n",
    )
    .expect("write");
    let libcall = t.path("libcallit.so");
    let cc = Command::new("cc")
        .args(["-m32", "-O1", "-fPIC", "-shared", "-o"])
        .arg(&libcall)
        .arg(&callee)
        .output()
        .expect("cc");
    assert!(cc.status.success(), "{}", String::from_utf8_lossy(&cc.stderr));
    let ifunc = "static int impl(int x) { return x + 100; }\n\
                 static void *resolve(void) { return (void *)impl; }\n\
                 int ifn(int) __attribute__((ifunc(\"resolve\")));\n\
                 int (*data_ptr)(int) = ifn;\n\
                 int (*got_ptr(void))(int) { int (*volatile p)(int) = ifn; return p; }\n";
    let program = format!(
        "#include <stdio.h>\n{ifunc}int callit(int (*)(int), int);\n\
         int main(void) {{ printf(\"%d %d %d\\n\", callit(data_ptr, 1), callit(got_ptr(), 2),\n\
         data_ptr == got_ptr()); return 0; }}\n"
    );
    for options in [&["-O1", "-pie", "-fPIE"][..], &["-O1", "-no-pie", "-fno-pie"]] {
        let exe = driver_with_bald(&t, "gcc", "ifunc.c", &program, options, &[&libcall]).expect("cc -m32");
        let ran = run(&exe);
        assert_eq!(String::from_utf8_lossy(&ran.stdout), "101 102 1\n", "{options:?}");
    }

    // The same pointers out of a bald-built library.
    let lib = t.path("libifunc.so");
    let src = t.path("libifunc.c");
    std::fs::write(&src, ifunc.replace("int ifn", "static int ifn")).expect("write");
    let obj = t.path("libifunc.o");
    object32(&src, &obj, &["-O1", "-fPIC"]);
    shared32(&lib, &obj);
    let records = readelf_clean(&["-r", "-W"], &lib);
    assert!(records.contains("R_386_IRELATIVE"), "{records}");
    let main = t.path("ifuncmain.c");
    std::fs::write(
        &main,
        "#include <stdio.h>\nextern int (*data_ptr)(int); int (*got_ptr(void))(int);\n\
         int callit(int (*)(int), int);\n\
         int main(void) { printf(\"%d %d %d\\n\", callit(data_ptr, 1), callit(got_ptr(), 2),\n\
         data_ptr == got_ptr()); return 0; }\n",
    )
    .expect("write");
    let exe = t.path("ifuncmain");
    let cc = Command::new("cc")
        .args(["-m32", "-o"])
        .arg(&exe)
        .arg(&main)
        .arg(&lib)
        .arg(&libcall)
        .arg(format!("-Wl,-rpath,{}", t.dir.path().display()))
        .output()
        .expect("cc");
    assert!(cc.status.success(), "{}", String::from_utf8_lossy(&cc.stderr));
    assert_eq!(String::from_utf8_lossy(&run(&exe).stdout), "101 102 1\n");
}

/// PIC code takes its own IFUNC's address `@GOTOFF` (clang's `-fPIE`
/// output), which only the `.iplt` stub can satisfy. A position-dependent
/// image makes that stub the address everywhere, data words included, as
/// GNU ld and lld do; a PIC image's stub jumps through %ebx and its words
/// take the resolver's answer, so the two would differ: refused there, as
/// by GNU ld.
#[test]
fn i386_gotoff_references_to_ifuncs_agree_with_data_or_are_refused() {
    if !tools() {
        eprintln!("skipping: no 32-bit toolchain or no ia32 emulation on this host");
        return;
    }
    let mut t = T::new();
    t.cc(
        "ifunc.s",
        ".text\n\
         impl: movl 4(%esp), %eax\n addl $5, %eax\n ret\n\
         .globl ifn\n.hidden ifn\n.type ifn, @gnu_indirect_function\n\
         ifn: call 1f\n1: popl %eax\n addl $_GLOBAL_OFFSET_TABLE_+[.-1b], %eax\n\
         leal impl@GOTOFF(%eax), %eax\n ret\n\
         .globl get_ifn\n\
         get_ifn: call 2f\n2: popl %eax\n addl $_GLOBAL_OFFSET_TABLE_+[.-2b], %eax\n\
         leal ifn@GOTOFF(%eax), %eax\n ret\n",
        true,
    );
    t.cc(
        "main.c",
        "int ifn(int); int (*get_ifn(void))(int);\n\
         int (*ptr)(int) = ifn;\n\
         void _start(void) {\n\
           int ok = get_ifn() == ptr;\n\
           __asm__ volatile(\"int $0x80\" :: \"a\"(1), \"b\"(ok ? 0 : 1));\n\
           for (;;);\n\
         }\n",
        true,
    );
    let exe = t.link_ok("fixed", &["-static"]);
    assert_eq!(run(&exe).status.code(), Some(0));
    for kind in ["-pie", "-shared"] {
        let (_, out) = t.link("pic", &[kind]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success() && stderr.contains("R_386_GOTOFF against STT_GNU_IFUNC symbol `ifn`"),
            "{kind}: {stderr}"
        );
    }
}

/// A PC-relative reference to the image's own IFUNC can likewise only be
/// its `.iplt` stub, while a PIC image's data words take the resolver's
/// answer: refused there, as by GNU ld, for every width.
#[test]
fn i386_pc_relative_references_to_ifuncs_are_refused_in_pic() {
    if !tools() {
        eprintln!("skipping: no 32-bit toolchain or no ia32 emulation on this host");
        return;
    }
    for (rtype, word) in [("R_386_PC32", ".long"), ("R_386_PC16", ".word"), ("R_386_PC8", ".byte")] {
        let mut t = T::new();
        t.cc(
            "ifunc.s",
            &format!(
                ".text\n.globl _start\n_start: ret\n\
                 .globl ifn\n.hidden ifn\n.type ifn, @gnu_indirect_function\nifn: ret\n\
                 .data\n.long ifn\n{word} ifn - .\n"
            ),
            true,
        );
        // A narrower field cannot reach `.iplt` from `.data` at all.
        if word == ".long" {
            t.link_ok("fixed", &["-static"]);
        }
        for kind in ["-pie", "-shared"] {
            let (_, out) = t.link("pic", &[kind]);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                !out.status.success() && stderr.contains(&format!("{rtype} against STT_GNU_IFUNC symbol `ifn`")),
                "{kind}: {stderr}"
            );
        }
    }
}

/// Non-PIC code calls an import with a plain R_386_PC32, which in an
/// executable lands on a PLT entry. A PIE's PLT entries jump through %ebx,
/// which only PIC callers set up, so the call cannot go there (bald once
/// linked it silently, and the program crashed). As GNU ld and lld do, the
/// loader fills the call instead, with a dynamic R_386_PC32: a text
/// relocation, refused under `-z text`. The same code links and runs as
/// a position-dependent executable, and -fPIE code as a PIE.
#[test]
fn i386_non_pic_calls_into_a_shared_library_are_text_relocations_in_a_pie() {
    if !tools() {
        eprintln!("skipping: no 32-bit toolchain or no ia32 emulation on this host");
        return;
    }
    let Some(glibc) = glibc32() else {
        eprintln!("skipping: no 32-bit glibc runtime on this host");
        return;
    };
    let t = T::new();
    let src = t.path("m.c");
    std::fs::write(
        &src,
        "#include <stdio.h>\n#include <stdlib.h>\n\
         int main(void){ char *p = getenv(\"PATH\"); puts(p ? \"ok\" : \"null\"); return 0; }\n",
    )
    .expect("write");
    let (nopie, pie) = (t.path("nopie.o"), t.path("pie.o"));
    object32(&src, &nopie, &["-O1", "-fno-pie"]);
    object32(&src, &pie, &["-O1", "-fPIE"]);

    let out = try_link_glibc32(&glibc, &t.path("bad"), true, &["-z", "text"], &[&nopie]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success() && stderr.contains("read-only section") && stderr.contains("-z notext"), "{stderr}");
    let textrel = t.path("textrel");
    let out = try_link_glibc32(&glibc, &textrel, true, &["-z", "notext"], &[&nopie]);
    assert!(out.status.success(), "{out:?}");
    let ran = run(&textrel);
    assert_eq!(String::from_utf8_lossy(&ran.stdout), "ok\n");
    let relocations = readelf_clean(&["-rW", "-d"], &textrel);
    assert!(relocations.contains("R_386_PC32") && relocations.contains("getenv"), "{relocations}");
    assert!(relocations.contains("TEXTREL"), "{relocations}");
    for (exe, is_pie, obj) in [("fixed", false, &nopie), ("pie", true, &pie)] {
        let exe = t.path(exe);
        link_glibc32(&glibc, &exe, is_pie, &[], &[obj]);
        let ran = run(&exe);
        assert_eq!(String::from_utf8_lossy(&ran.stdout), "ok\n", "{exe:?}");
    }
}

/// No dynamic relocation fills a 16- or 8-bit absolute field, so a PIC image
/// cannot point one at its own data: refused, as by lld.
#[test]
fn i386_narrow_absolute_fields_are_refused_in_pic_output() {
    if !tools() {
        eprintln!("skipping: no 32-bit toolchain or no ia32 emulation on this host");
        return;
    }
    for (name, insn, rtype) in [("abs16", "movw $foo, %ax", "R_386_16"), ("abs8", "movb $foo, %al", "R_386_8")] {
        let mut t = T::new();
        t.cc(
            &format!("{name}.s"),
            &format!(".text\n.globl _start\n_start:\n{insn}\nret\n.data\nfoo: .long 0\n"),
            false,
        );
        for kind in ["-pie", "-shared"] {
            let (_, out) = t.link("out", &[kind]);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                !out.status.success()
                    && stderr
                        .contains(&format!("{rtype} against `.data` cannot be used in a position-independent output")),
                "{name} {kind}: {stderr}"
            );
        }
        // Fixed addresses that fit: the data below 0x100, a page apart from
        // the text so the two LOADs do not map over each other.
        t.link_ok("fixed", &["-Ttext=0x1010", "-Tdata=0x40"]);
    }
}

/// An ELFCLASS32 object's compressed debug sections carry a 12-byte
/// Elf32_Chdr, which widening keeps: read as an Elf64_Chdr, the size word
/// was the reserved field and the input was refused. Their REL addends are
/// in the inflated bytes, not the header and stream. Both a compiler's
/// `-gz=zlib` output and bald's own `--compress-debug-sections=zlib` read
/// back, for i386 and 32-bit Arm alike.
#[test]
fn elf32_compressed_debug_sections_are_read() {
    if !bald_test_support_base::elf_tools::available("clang") {
        eprintln!("skipping: no clang");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("m.c");
    // Enough DWARF that compressing it pays: bald keeps a section whose
    // compressed form would not be smaller.
    let functions: String = (0..64).map(|i| format!("int compressed_fn{i}(int x) {{ return x + {i}; }}\n")).collect();
    std::fs::write(&source, functions).unwrap();
    let bald = |emulation: &str, args: &[&str], input: &Path, output: &Path| {
        let out = Command::new(bald_test_support_base::bald_bfd_executable())
            .args(["--no-fork", "-m", emulation, "-r"])
            .args(args)
            .arg(input)
            .arg("-o")
            .arg(output)
            .output()
            .unwrap();
        assert!(out.status.success(), "{emulation} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    };
    for (target, emulation) in [("i386-linux-gnu", "elf_i386"), ("armv7-linux-gnueabihf", "armelf_linux_eabi")] {
        let object = dir.path().join(format!("{target}.o"));
        let cc = Command::new("clang")
            .arg(format!("--target={target}"))
            .args(["-c", "-g", "-gz=zlib", "-o"])
            .arg(&object)
            .arg(&source)
            .output()
            .unwrap();
        assert!(cc.status.success(), "{}", String::from_utf8_lossy(&cc.stderr));
        let has_debug_info = |path: &Path| {
            let output = Command::new("llvm-dwarfdump").arg("--debug-info").arg(path).output().unwrap();
            assert!(output.status.success(), "{output:?}");
            String::from_utf8_lossy(&output.stdout).contains("compressed_fn")
        };
        let partial = dir.path().join(format!("{target}-r.o"));
        bald(emulation, &[], &object, &partial);
        assert!(has_debug_info(&partial), "{target}");
        let compressed = dir.path().join(format!("{target}-z.o"));
        bald(emulation, &["--compress-debug-sections=zlib"], &object, &compressed);
        assert!(
            readelf_stdout(&["-SW"], &compressed)
                .lines()
                .any(|line| line.contains(".debug_info ") && line.contains(" C ")),
            "{target}"
        );
        let again = dir.path().join(format!("{target}-rz.o"));
        bald(emulation, &[], &compressed, &again);
        assert!(has_debug_info(&again), "{target}");
    }
}

#[test]
fn icf_size32_uses_symbol_sizes_even_for_address_aliases() {
    if !tools() {
        eprintln!("skipping: host cannot build/run i386 ELF");
        return;
    }
    let mut t = T::new();
    t.cc(
        "sizes.s",
        r#"
.text
.globl _start
_start: call f; mov %eax,%esi; call g; sub %esi,%eax; mov %eax,%ebx; mov $1,%eax; int $0x80
.section .text.f,"ax",@progbits
.globl f
f: mov $a@SIZE,%eax; ret
.section .text.g,"ax",@progbits
.globl g
g: mov $b@SIZE,%eax; ret
.data
.globl a,b
.type a,@object
.type b,@object
a:
b: .space 2
.size a,1
.size b,2
"#,
        false,
    );
    for mode in ["--icf=none", "--icf=all"] {
        let exe = t.link_ok("sizes", &[mode]);
        assert_eq!(run(&exe).status.code(), Some(1), "{mode}");
    }
}

#[cfg(unix)]
fn shared32(library: &Path, object: &Path) {
    let output = Command::new(bald_test_support_base::bald_bfd_executable())
        .args(["--no-fork", "-m", "elf_i386", "-shared", "-o"])
        .arg(library)
        .arg(object)
        .output()
        .expect("run bald");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
}

/// coreboot's reset vector: `.reset` at 0xfffffff0 jumps back to 16-bit
/// code at 0xffff0100 (the 16-bit displacement wraps within the segment),
/// and the empty `.text` the assembler leaves lands at 4 GiB: GNU ld drops
/// it, lld keeps it at 0.
#[test]
fn i386_reset_vector_reaches_back_to_its_16_bit_entry() {
    if !tools() {
        eprintln!("skipping: no 32-bit toolchain or no ia32 emulation on this host");
        return;
    }
    let mut t = T::new();
    t.cc(
        "reset.s",
        ".code16\n.section .start16,\"ax\",@progbits\n.globl _start16bit\n\
         _start16bit:\n cli\n hlt\n\
         .section .reset,\"ax\",@progbits\n.globl _start\n_start:\n jmp _start16bit\n .space 13\n",
        false,
    );
    let lld = t.path("ld.lld");
    bald_test_support_lld::stage_elf_linker(bald_test_support_base::bald_bfd_executable(), &lld).unwrap();
    for (name, middle) in [("orphan", ""), ("placed", "  .text : { *(.text) }\n")] {
        let script = t.path(&format!("{name}.ld"));
        std::fs::write(
            &script,
            format!(
                "SECTIONS {{\n  . = 0xffff0100;\n  .start16 : {{ *(.start16) }}\n{middle}  \
                 . = 0xfffffff0;\n  .reset : {{ *(.reset) }}\n}}\n"
            ),
        )
        .expect("write script");
        for linker in [bald_test_support_base::bald_bfd_executable().as_path(), lld.as_path()] {
            let exe = t.path(name);
            let out = Command::new(linker)
                .args(["--no-fork", "-m", "elf_i386", "-e", "_start", "-T"])
                .arg(&script)
                .arg("-o")
                .arg(&exe)
                .args(&t.objects)
                .output()
                .expect("run bald");
            assert!(out.status.success(), "{name} {}: {}", linker.display(), String::from_utf8_lossy(&out.stderr));
            // jmp rel16: 0xffff0100 - (0xfffffff0 + 3), wrapped to 16 bits.
            assert_eq!(read_at_va(&exe, 0xffff_fff0, 3), [0xe9, 0x0d, 0x01]);
            let headers = sections(&exe);
            let text = headers.lines().find(|line| line.contains(" .text "));
            if name == "orphan" {
                if linker == lld.as_path() {
                    assert!(text.is_some_and(|l| l.contains(" 00000000 ")), "{headers}");
                } else {
                    assert!(text.is_none(), "{headers}");
                }
            }
        }
    }
}

/// Assemble `source` as `name` and link the objects with bald, returning
/// bald's output.
fn asm_link(t: &T, args: &[&str], sources: &[(&str, &str)], out: &Path) -> Output {
    let objects: Vec<PathBuf> = sources
        .iter()
        .map(|(name, source)| {
            let src = t.path(name);
            std::fs::write(&src, source).expect("write source");
            let obj = src.with_extension("o");
            object32(&src, &obj, &[]);
            obj
        })
        .collect();
    Command::new(bald_test_support_base::bald_bfd_executable())
        .args(["--no-fork", "-m", "elf_i386", "-dynamic-linker"])
        .arg(i386::loader())
        .args(args)
        .args(&objects)
        .arg("-o")
        .arg(out)
        .output()
        .expect("run bald")
}

fn asm_link_ok(t: &T, args: &[&str], sources: &[(&str, &str)], out: &Path) {
    let linked = asm_link(t, args, sources, out);
    assert!(linked.status.success(), "{args:?}: {}", String::from_utf8_lossy(&linked.stderr));
}

fn run_in(t: &T, exe: &Path) -> Option<i32> {
    i386::output(exe, |command| {
        command.env("LD_LIBRARY_PATH", t.dir.path());
    })
    .expect("run the linked program")
    .status
    .code()
}

/// An i386 PIC image's `.iplt` stub jumps through %ebx, which a caller in
/// another module never points at this one's GOT: a library's protected or
/// -Bsymbolic IFUNC, and a PIE's, are exported as STT_GNU_IFUNC at the
/// resolver, as GNU ld exports them, so the other module's loader runs the
/// resolver itself.
#[test]
fn i386_pic_ifuncs_are_exported_at_their_resolvers() {
    if !tools() || !i386::loader().exists() {
        eprintln!("skipping: no 32-bit toolchain, ia32 emulation or loader on this host");
        return;
    }
    let t = T::new();
    let ifunc = |visibility: &str, user: &str| {
        format!(
            ".text\n.globl gifn\n{visibility}\n.type gifn, @gnu_indirect_function\n\
             gifn: call 0f\n0: popl %eax\naddl $gimpl-0b, %eax\nret\n\
             gimpl: movl $0x77, %eax\nret\n\
             .globl user\n.type user, @function\nuser: call 0f\n0: popl %ecx\n\
             addl $_GLOBAL_OFFSET_TABLE_+[.-0b], %ecx\n{user}\nret\n"
        )
    };
    let protected = ifunc(".protected gifn", ".data\n.long gifn\n.text");
    let symbolic = ifunc("", "movl gifn@GOT(%ecx), %eax");
    let main = ".text\n.globl _start\n_start: call gifn@PLT\nmovl %eax, %ebx\n\
                movl $1, %eax\nint $0x80\n";
    std::fs::write(t.path("main.s"), main).expect("write source");
    object32(&t.path("main.s"), &t.path("main.o"), &[]);
    let lib = t.path("libifunc.so");
    for (name, source, options) in
        [("protected.s", &protected, &["-shared"][..]), ("symbolic.s", &symbolic, &["-shared", "-Bsymbolic"])]
    {
        asm_link_ok(&t, options, &[(name, source)], &lib);
        let dynsym = readelf_clean(&["--dyn-syms", "-W"], &lib);
        assert!(dynsym.lines().any(|l| l.contains("IFUNC") && l.ends_with(" gifn")), "{name}: {dynsym}");
        let exe = t.path("main");
        let linked = Command::new(bald_test_support_base::bald_bfd_executable())
            .args(["--no-fork", "-m", "elf_i386", "-dynamic-linker"])
            .arg(i386::loader())
            .arg(t.path("main.o"))
            .arg(&lib)
            .arg("-o")
            .arg(&exe)
            .output()
            .expect("run bald");
        assert!(linked.status.success(), "{linked:?}");
        assert_eq!(run_in(&t, &exe), Some(0x77), "{name}");
    }

    // A PIE's own IFUNC, which a library calls back through its PLT.
    let callit = t.path("libcallit.so");
    asm_link_ok(
        &t,
        &["-shared"],
        &[(
            "callit.s",
            ".text\n.globl callit\n.type callit, @function\ncallit: pushl %ebx\n\
             call 0f\n0: popl %ebx\naddl $_GLOBAL_OFFSET_TABLE_+[.-0b], %ebx\n\
             call eifn@PLT\npopl %ebx\nret\n",
        )],
        &callit,
    );
    let pie = t.path("pie");
    let pie_main = ".text\n.globl _start\n_start: call 0f\n0: popl %ebx\n\
                    addl $_GLOBAL_OFFSET_TABLE_+[.-0b], %ebx\ncall eifn@PLT\n\
                    call callit@PLT\nmovl %eax, %ebx\nmovl $1, %eax\nint $0x80\n\
                    .globl eifn\n.type eifn, @gnu_indirect_function\n\
                    eifn: call 0f\n0: popl %eax\naddl $eimpl-0b, %eax\nret\n\
                    eimpl: movl $0x88, %eax\nret\n";
    let src = t.path("pie.s");
    std::fs::write(&src, pie_main).expect("write source");
    object32(&src, &t.path("pie.o"), &[]);
    let linked = Command::new(bald_test_support_base::bald_bfd_executable())
        .args(["--no-fork", "-m", "elf_i386", "-pie", "-dynamic-linker"])
        .arg(i386::loader())
        .arg(t.path("pie.o"))
        .arg(&callit)
        .arg("-o")
        .arg(&pie)
        .output()
        .expect("run bald");
    assert!(linked.status.success(), "{linked:?}");
    let dynsym = readelf_clean(&["--dyn-syms", "-W"], &pie);
    assert!(dynsym.lines().any(|l| l.contains("IFUNC") && l.ends_with(" eifn")), "{dynsym}");
    assert_eq!(run_in(&t, &pie), Some(0x88));
}

/// An executable relaxes a general-dynamic access to an imported
/// thread-local to initial-exec, as GNU ld and lld do: `movl %gs:0, %eax;
/// subl x@gottpoff(%reg), %eax` with an R_386_TLS_TPOFF32 slot, for each of
/// the psABI's call forms, so no `___tls_get_addr` is needed. A sequence it
/// cannot relax with no `___tls_get_addr` to call is refused (bald read an
/// unresolved value for the call's GOT slot).
#[test]
fn i386_executables_relax_imported_general_dynamic_tls_to_initial_exec() {
    if !tools() || !i386::loader().exists() {
        eprintln!("skipping: no 32-bit toolchain, ia32 emulation or loader on this host");
        return;
    }
    let t = T::new();
    let lib = t.path("libtls.so");
    asm_link_ok(
        &t,
        &["-shared"],
        &[(
            "tls.s",
            ".section .tdata,\"awT\",@progbits\n.globl tother\n.type tother, @object\n\
             .size tother, 4\ntother: .long 99\n",
        )],
        &lib,
    );
    let program = |sequence: &str| {
        format!(
            ".text\n.globl _start\n_start: call 0f\n0: popl %ebx\n\
             addl $_GLOBAL_OFFSET_TABLE_+[.-0b], %ebx\n{sequence}\n\
             movl (%eax), %ebx\nmovl $1, %eax\nint $0x80\n"
        )
    };
    let main = t.path("main");
    for (name, sequence) in [
        ("sib", "leal tother@tlsgd(,%ebx,1), %eax\ncall ___tls_get_addr@PLT"),
        ("nop", "movl %ebx, %edx\nleal tother@tlsgd(%edx), %eax\ncall ___tls_get_addr@PLT\nnop"),
        ("noplt", "leal tother@tlsgd(%ebx), %eax\ncall *___tls_get_addr@GOT(%ebx)"),
    ] {
        for pie in [false, true] {
            let mut options = vec![lib.to_str().unwrap()];
            if pie {
                options.push("-pie");
            }
            // No ld-linux.so.2 on the line: nothing defines `___tls_get_addr`.
            asm_link_ok(&t, &options, &[(&format!("{name}.s"), &program(sequence))], &main);
            let relocations = readelf_clean(&["-rW"], &main);
            assert!(
                relocations.contains("R_386_TLS_TPOFF32") && relocations.contains("tother"),
                "{name} {pie}: {relocations}"
            );
            assert_eq!(run_in(&t, &main), Some(99), "{name} pie={pie}");
        }
    }
    let kept = asm_link(
        &t,
        &[lib.to_str().unwrap()],
        &[("kept.s", &program("leal tother@tlsgd(%ebx), %eax\nnop\ncall *___tls_get_addr@GOT(%ebx)"))],
        &main,
    );
    let stderr = String::from_utf8_lossy(&kept.stderr);
    assert!(
        !kept.status.success()
            && stderr.contains("undefined symbol ___tls_get_addr (reference survived TLS relaxation)"),
        "{stderr}"
    );
}

/// A shared library's R_386_PC32 to a symbol the loader may bind elsewhere
/// is a dynamic R_386_PC32, as GNU ld and lld write it: here bound to the
/// executable's interposing `dat`. In read-only bytes it is a text
/// relocation, refused under `-z text` (lld's default).
#[test]
fn i386_shared_library_pc32_to_a_preemptible_symbol_is_a_dynamic_record() {
    if !tools() || !i386::loader().exists() {
        eprintln!("skipping: no 32-bit toolchain, ia32 emulation or loader on this host");
        return;
    }
    let t = T::new();
    // check() is 0 when the word plus its own address is `dat`'s GOT value.
    let library = |section: &str| {
        format!(
            ".data\n.globl dat\n.type dat, @object\n.size dat, 4\ndat: .long 7\n\
             {section}\nw: .long dat - .\n\
             .text\n.globl check\n.type check, @function\ncheck: pushl %ebx\n\
             call 0f\n0: popl %ebx\naddl $_GLOBAL_OFFSET_TABLE_+[.-0b], %ebx\n\
             leal w@GOTOFF(%ebx), %ecx\nmovl (%ecx), %eax\naddl %ecx, %eax\n\
             subl dat@GOT(%ebx), %eax\npopl %ebx\nret\n"
        )
    };
    let main = ".text\n.globl _start\n_start: call check\nmovl %eax, %ebx\n\
                movl $1, %eax\nint $0x80\n\
                .data\n.globl dat\n.type dat, @object\n.size dat, 4\ndat: .long 1\n";
    let lib = t.path("libpc.so");
    let exe = t.path("main");
    let writable = library(".section .data.w, \"aw\"");
    asm_link_ok(&t, &["-shared"], &[("writable.s", &writable)], &lib);
    let relocations = readelf_clean(&["-rW"], &lib);
    assert!(relocations.lines().any(|l| l.contains("R_386_PC32") && l.contains("dat")), "{relocations}");
    asm_link_ok(&t, &[lib.to_str().unwrap()], &[("main.s", main)], &exe);
    assert_eq!(run_in(&t, &exe), Some(0));

    let readonly = library(".section .rodata, \"a\"");
    let refused = asm_link(&t, &["-shared", "-z", "text"], &[("readonly.s", &readonly)], &lib);
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        !refused.status.success()
            && stderr.contains("relocation R_386_PC32 cannot be used against symbol `dat' in read-only section"),
        "{stderr}"
    );
    asm_link_ok(&t, &["-shared", "-z", "notext"], &[("readonly.s", &readonly)], &lib);
    assert!(readelf_clean(&["-d", "-W"], &lib).contains("(TEXTREL)"));
    asm_link_ok(&t, &[lib.to_str().unwrap()], &[("main.s", main)], &exe);
    assert_eq!(run_in(&t, &exe), Some(0));
}

/// A frame naming its personality routine PC-relative (`0x1b`), as gas
/// writes `.cfi_personality 0x1b`, through an R_386_PC32: an executable
/// gives the routine a shared library defines a PLT entry's address, as LLD
/// does, and a shared library is told to recompile instead of an internal
/// error.
#[test]
fn a_pc_relative_personality_from_a_shared_library_gets_a_plt_entry() {
    if !tools() {
        eprintln!("skipping: no 32-bit x86 toolchain");
        return;
    }
    let t = T::new();
    let (source, object) = (t.path("p.s"), t.path("p.o"));
    std::fs::write(
        &source,
        ".text\n.globl f\nf: .cfi_startproc\n.cfi_personality 0x1b, __gxx_personality_v0\nret\n.cfi_endproc\n",
    )
    .unwrap();
    object32(&source, &object, &[]);
    let (routine, routine_object) = (t.path("pers.s"), t.path("pers.o"));
    std::fs::write(
        &routine,
        ".text\n.globl __gxx_personality_v0\n.type __gxx_personality_v0,@function\n__gxx_personality_v0: ret\n",
    )
    .unwrap();
    object32(&routine, &routine_object, &[]);
    let lld = bald_test_support_base::bald_as(t.dir.path(), "ld.lld");
    let link = |args: &[&std::ffi::OsStr]| Command::new(&lld).env("BALD_CACHE", "0").args(args).output().unwrap();
    let library = t.path("libpers.so");
    let out = link(&[
        "-m".as_ref(),
        "elf_i386".as_ref(),
        "-shared".as_ref(),
        routine_object.as_os_str(),
        "-o".as_ref(),
        library.as_os_str(),
    ]);
    assert!(out.status.success(), "{out:?}");
    let exe = t.path("e");
    let out = link(&[
        "-m".as_ref(),
        "elf_i386".as_ref(),
        "-e".as_ref(),
        "f".as_ref(),
        object.as_os_str(),
        library.as_os_str(),
        "-o".as_ref(),
        exe.as_os_str(),
    ]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let frames = Command::new("llvm-dwarfdump").arg("--eh-frame").arg(&exe).output().unwrap();
    let frames = String::from_utf8_lossy(&frames.stdout);
    let personality =
        frames.lines().find_map(|l| l.trim().strip_prefix("Personality Address:")).expect("a personality");
    let personality = u64::from_str_radix(personality.trim(), 16).unwrap();
    let plt = sections(&exe).lines().find(|l| l.contains(" .plt ")).map(str::to_owned).expect("a .plt");
    let fields: Vec<&str> = plt.split_whitespace().collect();
    let at = fields.iter().position(|f| *f == "PROGBITS").unwrap();
    let (start, size) =
        (u64::from_str_radix(fields[at + 1], 16).unwrap(), u64::from_str_radix(fields[at + 3], 16).unwrap());
    assert!((start + 16..start + size).contains(&personality), "{personality:#x} outside .plt at {start:#x}+{size:#x}");
    let out = link(&[
        "-m".as_ref(),
        "elf_i386".as_ref(),
        "-shared".as_ref(),
        object.as_os_str(),
        library.as_os_str(),
        "-o".as_ref(),
        t.path("p.so").as_os_str(),
    ]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && stderr.contains("recompile with -fPIC") && !stderr.contains("internal"),
        "{stderr}"
    );
}
