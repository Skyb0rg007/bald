//! SPARC V9 (sparc64) tests: a big-endian target whose PLT is code the
//! loader rewrites.
//!
//! Where the host has `sparc64-linux-gnu-gcc` and `qemu-sparc64`, these link
//! real glibc programs with bald (as the compiler driver's `ld`) and run
//! them: static, dynamic, PIE, lazy and eager binding, a PLT past the 32764
//! small entries, shared libraries both ways round with GNU ld, every TLS
//! model and its relaxations, IFUNC, interposition inside a library, and
//! every relocation form checked at run time. Debian ships no sparc64 C++
//! compiler, so the C++ test builds with `clang++ --target=sparc64` against
//! the sysroot's `libstdc++.so.6` when that works. Every test skips cleanly
//! when the toolchain or the emulator is missing.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::cross::gnu_and_qemu;
use bald_test_support_base::fs::make_file_link;

const SYSROOT: &str = "/usr/sparc64-linux-gnu";

fn tools() -> Option<(&'static str, &'static str)> {
    gnu_and_qemu(
        "sparc64-linux-gnu-gcc",
        &["qemu-sparc64-static", "qemu-sparc64"],
    )
    .filter(|_| Path::new(SYSROOT).join("lib/libc.a").exists())
}

macro_rules! require_tools {
    () => {
        match tools() {
            Some(tools) => tools,
            None => {
                eprintln!("skipping: no sparc64-linux-gnu toolchain, sysroot or qemu-sparc64");
                return;
            }
        }
    };
}

struct T {
    dir: tempfile::TempDir,
    qemu: &'static str,
}

impl T {
    fn new(qemu: &'static str) -> T {
        let t = T {
            dir: tempfile::tempdir().expect("tempdir"),
            qemu,
        };
        let bdir = t.path("bdir");
        std::fs::create_dir_all(&bdir).unwrap();
        make_file_link(Path::new(env!("CARGO_BIN_EXE_bald")), bdir.join("ld")).unwrap();
        t
    }
    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }
    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.path(name), text).unwrap();
    }
    /// Run the cross compiler driver; `bald` selects bald as its linker.
    fn driver(&self, bald: bool, args: &[&str]) -> Output {
        let mut cmd = Command::new("sparc64-linux-gnu-gcc");
        if bald {
            cmd.arg(format!("-B{}", self.path("bdir").display()));
        }
        cmd.current_dir(self.dir.path())
            .args(args)
            .output()
            .expect("run the cross compiler")
    }
    fn ok(&self, bald: bool, args: &[&str]) {
        let out = self.driver(bald, args);
        assert!(
            out.status.success(),
            "{args:?} failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    fn cc(&self, args: &[&str]) {
        self.ok(true, args);
    }
    fn gnu(&self, args: &[&str]) {
        self.ok(false, args);
    }
    fn fails(&self, args: &[&str]) -> String {
        let out = self.driver(true, args);
        assert!(!out.status.success(), "{args:?} unexpectedly linked");
        String::from_utf8_lossy(&out.stderr).into_owned()
    }
    fn run(&self, exe: &str, env: &[(&str, &str)]) -> (String, Option<i32>) {
        let mut set = format!("LD_LIBRARY_PATH={}", self.dir.path().display());
        for (key, value) in env {
            set.push_str(&format!(",{key}={value}"));
        }
        let out = Command::new(self.qemu)
            .env("QEMU_LD_PREFIX", SYSROOT)
            .env("QEMU_SET_ENV", set)
            .arg(self.path(exe))
            .output()
            .expect("run under qemu");
        (
            String::from_utf8_lossy(&out.stdout).into_owned()
                + &String::from_utf8_lossy(&out.stderr),
            out.status.code(),
        )
    }
    fn expect(&self, exe: &str, want: &str) {
        let (out, code) = self.run(exe, &[]);
        assert_eq!(out, want, "{exe} printed the wrong thing");
        assert_eq!(code, Some(0), "{exe} exited {code:?}");
    }
    /// readelf's view, which must come with no complaint about the image.
    fn readelf(&self, args: &[&str], name: &str) -> String {
        let out = Command::new("sparc64-linux-gnu-readelf")
            .args(args)
            .arg("-W")
            .arg(self.path(name))
            .output()
            .expect("readelf");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.trim().is_empty(),
            "readelf {args:?} {name}: {stderr}"
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }
}

/// Symbolic dynamic relocations as (type, symbol) pairs, sorted: what the
/// loader binds, without addresses. GNU ld keeps GOT slots for local
/// addresses that bald (like mold) relaxes to arithmetic, pads `.rela.dyn`
/// with `R_SPARC_NONE`, and names an IFUNC's PLT slot `R_SPARC_JMP_IREL`
/// where bald has an `R_SPARC_IRELATIVE` GOT slot; those are left out.
fn relocations(t: &T, name: &str) -> Vec<String> {
    let mut out: Vec<String> = t
        .readelf(&["-r"], name)
        .lines()
        .filter(|line| line.contains("R_SPARC_"))
        .map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let symbol = fields
                .get(4)
                .map_or("", |s| s.split('@').next().unwrap_or(""));
            format!("{} {symbol}", fields[2])
        })
        .filter(|r| {
            !r.starts_with("R_SPARC_RELATIVE")
                && !r.starts_with("R_SPARC_NONE")
                && !r.starts_with("R_SPARC_JMP_IREL")
                && !r.starts_with("R_SPARC_IRELATIVE")
        })
        .collect();
    out.sort();
    out
}

/// A section's address, from readelf's section table.
fn section_addr(t: &T, exe: &str, name: &str) -> u64 {
    let table = t.readelf(&["-S"], exe);
    let line = table
        .lines()
        .find(|line| line.split_whitespace().nth(1) == Some(name))
        .unwrap_or_else(|| panic!("no {name} in\n{table}"));
    let fields: Vec<&str> = line.split_whitespace().collect();
    u64::from_str_radix(fields[3], 16).unwrap()
}

const HELLO: &str = r#"
#include <stdio.h>
#include <stdlib.h>
static __thread int counter = 40;
int main(int argc, char **argv) {
    char *p = malloc(16);
    counter += argc;
    printf("sparc64 ok %d %d\n", counter, p != NULL);
    return 0;
}
"#;

#[test]
fn static_dynamic_and_position_independent_programs_run() {
    let (_, qemu) = require_tools!();
    let t = T::new(qemu);
    t.write("hello.c", HELLO);
    // glibc ships no rcrt1.o for sparc64, so there is no static PIE to make.
    for (exe, mode) in [("static", "-static"), ("nopie", "-no-pie"), ("pie", "-pie")] {
        t.cc(&[mode, "-fPIE", "-O2", "hello.c", "-o", exe]);
        t.expect(exe, "sparc64 ok 41 1\n");
    }
    let header = t.readelf(&["-h"], "nopie");
    assert!(header.contains("big endian"), "{header}");
    assert!(header.contains("Sparc v9"), "{header}");
    // crt1.o and libc_nonshared.a say RMO, and so does the output.
    assert!(header.contains("0x2, rmo"), "{header}");
    // GNU ld's text start for a fixed-position sparc64 executable.
    assert!(t.readelf(&["-l"], "nopie").contains("0x0000000000100000"));
    // The PLT is writable code, 256-byte aligned, and it is what
    // DT_PLTGOT names: there is no .got.plt.
    let sections = t.readelf(&["-S"], "pie");
    let plt = sections
        .lines()
        .find(|line| line.contains(" .plt "))
        .expect(".plt");
    assert!(
        plt.contains(" WAX ") && plt.trim_end().ends_with("256"),
        "{plt}"
    );
    assert!(!sections.contains(".got.plt"), "{sections}");
    let dynamic = t.readelf(&["-d"], "pie");
    let pltgot = dynamic
        .lines()
        .find(|line| line.contains("(PLTGOT)"))
        .expect("DT_PLTGOT");
    assert!(
        pltgot.ends_with(&format!("{:#x}", section_addr(&t, "pie", ".plt"))),
        "{pltgot}"
    );
    // An absolute address cannot go into a PIE.
    t.cc(&["-O2", "-fno-pic", "-c", "hello.c", "-o", "abs.o"]);
    let error = t.fails(&["-pie", "abs.o", "-o", "bad"]);
    assert!(error.contains("recompile with -fPIC"), "{error}");
}

const LIB: &str = r#"
__thread int lib_tls = 100;
static __thread int lib_local = 7;
int lib_data = 5;
int (*saved)(int);
int lib_add(int x) { return x + lib_data + lib_tls + lib_local; }
int lib_call(int (*f)(int), int x) { saved = f; return saved(x); }
extern int exe_var;
int read_exe(void) { return exe_var; }
static int impl1(void) { return 11; }
static int impl2(void) { return 22; }
static void *resolve(void) { return lib_data == 5 ? (void *)impl1 : (void *)impl2; }
int picked(void) __attribute__((ifunc("resolve")));
"#;

const MAIN: &str = r#"
#include <stdio.h>
extern __thread int lib_tls;
__thread int exe_tls = 9;
extern int lib_data;
int exe_var = 77;
int lib_add(int), lib_call(int (*)(int), int), read_exe(void), picked(void);
static int twice(int x) { return 2 * x; }
static int one(void) { return 1; }
static void *pick_one(void) { return (void *)one; }
int local_ifunc(void) __attribute__((ifunc("pick_one")));
int main(void) {
    printf("%d %d %d %d %d %d %d %d\n", lib_add(1), lib_call(twice, 21), read_exe(),
           lib_tls, lib_data, picked(), local_ifunc(), exe_tls);
    lib_data = 6;
    printf("%d %d\n", lib_data, lib_add(0));
    return 0;
}
"#;

const MAIN_OUT: &str = "113 42 77 100 5 11 1 9\n6 113\n";

#[test]
fn shared_libraries_bind_eagerly_and_lazily_and_match_gnu_ld() {
    let (_, qemu) = require_tools!();
    let t = T::new(qemu);
    t.write("lib.c", LIB);
    t.write("main.c", MAIN);
    t.cc(&["-fPIC", "-shared", "-O2", "lib.c", "-o", "libl.so"]);
    for (exe, mode) in [
        ("nopie", "-no-pie"),
        ("pie", "-pie"),
        ("now", "-Wl,-z,now"),
        ("lazy", "-Wl,-z,lazy"),
        ("sysv", "-Wl,--hash-style=sysv"),
        ("both", "-Wl,--hash-style=both"),
    ] {
        t.cc(&[mode, "-fPIE", "-O2", "main.c", "-L.", "-ll", "-o", exe]);
        t.expect(exe, MAIN_OUT);
    }
    // Every call through the loader's resolver, not just the first.
    let (out, code) = t.run("lazy", &[("LD_BIND_NOT", "1")]);
    assert_eq!((out.as_str(), code), (MAIN_OUT, Some(0)));
    // The same objects through GNU ld: the same symbols bound the same ways.
    t.gnu(&["-fPIC", "-shared", "-O2", "lib.c", "-o", "libgnu.so"]);
    t.gnu(&["-fPIE", "-pie", "-O2", "main.c", "-L.", "-ll", "-o", "gnu"]);
    assert_eq!(relocations(&t, "libl.so"), relocations(&t, "libgnu.so"));
    assert_eq!(relocations(&t, "pie"), relocations(&t, "gnu"));
    // And each linker's library under the other's program.
    t.expect("gnu", MAIN_OUT);
    std::fs::copy(t.path("libgnu.so"), t.path("libl.so")).unwrap();
    t.expect("pie", MAIN_OUT);
    t.expect("lazy", MAIN_OUT);
}

/// A call inside a library to its own exported function goes through the
/// PLT, so a preloaded definition takes it over.
#[test]
fn a_library_call_to_its_own_export_can_be_interposed() {
    let (_, qemu) = require_tools!();
    let t = T::new(qemu);
    t.write(
        "ilib.c",
        "int helper(int x) { return x + 1; }\nint compute(int x) { return helper(x) * 10; }\n",
    );
    t.write("ipre.c", "int helper(int x) { return x + 1000; }\n");
    t.write(
        "imain.c",
        "#include <stdio.h>\nint compute(int);\nint main(void) { printf(\"r=%d\\n\", compute(5)); return 0; }\n",
    );
    t.cc(&["-O2", "-fPIC", "-shared", "ilib.c", "-o", "libimain.so"]);
    t.cc(&["-O2", "-fPIC", "-shared", "ipre.c", "-o", "libipre.so"]);
    t.cc(&["-O2", "imain.c", "-L.", "-limain", "-o", "imain"]);
    t.expect("imain", "r=60\n");
    let preload = t.path("libipre.so");
    let (out, code) = t.run("imain", &[("LD_PRELOAD", preload.to_str().unwrap())]);
    assert_eq!((out.as_str(), code), ("r=10050\n", Some(0)));
}

const TLS: &str = r#"
__thread int gd_var = 3;
static __thread int ld_var = 4;
static __thread int ld_var2 = 40;
int bump_ext(void);
int f(void) { return bump_ext() + gd_var + ld_var + ld_var2; }
"#;

const TLS_EXT: &str = r#"
extern __thread int ext;
int bump_ext(void) { return ++ext; }
"#;

const TLS_MAIN: &str = r#"
#include <stdio.h>
#include <pthread.h>
int f(void);
static void *thread(void *p) { return (void *)(long)f(); }
int main(void) {
    pthread_t t; void *r; int a = f();
    pthread_create(&t, 0, thread, 0); pthread_join(t, &r);
    printf("%d %ld\n", a, (long)r);
    return 0;
}
"#;

#[test]
fn every_tls_model_links_statically_dynamically_and_in_a_library() {
    let (_, qemu) = require_tools!();
    let t = T::new(qemu);
    t.write("tls.c", TLS);
    t.write("ext.c", TLS_EXT);
    t.write("main.c", TLS_MAIN);
    t.write("def.c", "__thread int ext = 1000;\n");
    t.cc(&["-O2", "-fPIE", "-c", "main.c", "def.c"]);
    t.cc(&["-fPIC", "-shared", "def.c", "-o", "libdef.so"]);
    for model in [
        "global-dynamic",
        "local-dynamic",
        "initial-exec",
        "local-exec",
    ] {
        let pic = if model == "local-exec" {
            "-fPIE"
        } else {
            "-fPIC"
        };
        let flag = format!("-ftls-model={model}");
        let object = format!("{model}.o");
        let ext = format!("{model}-ext.o");
        t.cc(&["-O2", pic, &flag, "-c", "tls.c", "-o", &object]);
        // `ext` lives in another module: a model that assumes this one
        // would read the wrong block (GNU ld's output crashes too).
        t.cc(&["-O2", pic, "-c", "ext.c", "-o", &ext]);
        // In an executable, general- and local-dynamic relax: a static
        // libc.a has no __tls_get_addr to call.
        for mode in ["-static", "-no-pie", "-pie"] {
            let exe = format!("{model}{mode}");
            t.cc(&[
                mode,
                &object,
                &ext,
                "main.o",
                "def.o",
                "-o",
                &exe,
                "-lpthread",
            ]);
            t.expect(&exe, "1048 1048\n");
        }
        if model != "local-exec" {
            // Kept in a library: DTPMOD/DTPOFF and TPOFF for the loader.
            let lib = format!("lib{}.so", model.replace('-', ""));
            t.cc(&["-shared", &object, &ext, "-o", &lib]);
            let exe = format!("{model}-dso");
            let name = format!("-l{}", model.replace('-', ""));
            t.cc(&["main.o", "-L.", &name, "-ldef", "-o", &exe, "-lpthread"]);
            t.expect(&exe, "1048 1048\n");
        }
    }
    let relocs = relocations(&t, "libglobaldynamic.so");
    for want in [
        "R_SPARC_TLS_DTPMOD64 ext",
        "R_SPARC_TLS_DTPOFF64 ext",
        "R_SPARC_JMP_SLOT __tls_get_addr",
    ] {
        assert!(relocs.iter().any(|r| r == want), "{want}: {relocs:?}");
    }
    let relocs = relocations(&t, "libinitialexec.so");
    assert!(
        relocs.iter().any(|r| r == "R_SPARC_TLS_TPOFF64 gd_var"),
        "{relocs:?}"
    );
    // Variant 2: the block sits just below the thread pointer.
    assert!(t.readelf(&["-l"], "local-exec-static").contains("TLS"));
}

#[test]
fn ifuncs_resolve_in_static_and_dynamic_programs() {
    let (_, qemu) = require_tools!();
    let t = T::new(qemu);
    t.write(
        "ifunc.c",
        r#"
#include <stdio.h>
static int a(void) { return 5; }
static int b(void) { return 6; }
static int use_b;
static void *pick(void) { return use_b ? (void *)b : (void *)a; }
int chosen(void) __attribute__((ifunc("pick")));
int (*const address)(void) = chosen;
int main(void) { printf("%d %d %d\n", chosen(), address(), address == chosen); return 0; }
"#,
    );
    for (exe, mode) in [("static", "-static"), ("nopie", "-no-pie"), ("pie", "-pie")] {
        t.cc(&[mode, "-fPIE", "-O2", "ifunc.c", "-o", exe]);
        t.expect(exe, "5 5 1\n");
    }
    // A static image resolves its IFUNCs from .rela.iplt; a dynamic one's
    // loader from .rela.dyn, where mold also puts them on SPARC.
    assert!(t.readelf(&["-r"], "static").contains("R_SPARC_IRELATIVE"));
    assert!(t.readelf(&["-S"], "static").contains(".rela.iplt"));
    assert!(t.readelf(&["-r"], "pie").contains("R_SPARC_IRELATIVE"));
}

/// More imports than the 32764 small PLT entries 1 MiB of `.plt` holds:
/// the rest are large entries grouped in blocks of 160, reached through
/// data words the loader fills. Called lazily and eagerly, and by address.
#[test]
fn a_plt_past_the_small_entries_binds_lazily_and_eagerly() {
    let (_, qemu) = require_tools!();
    let t = T::new(qemu);
    const N: usize = 33_000;
    let mut lib = String::from("\t.text\n");
    let mut calls = String::from(
        "\t.text\n\t.global call_all\ncall_all:\n\tsave %sp, -176, %sp\n\tmov 0, %l0\n",
    );
    for i in 0..N {
        lib.push_str(&format!(
            "\t.global f{i}\n\t.type f{i}, #function\nf{i}:\n\tretl\n\t mov {}, %o0\n",
            i % 7
        ));
        calls.push_str(&format!("\tcall f{i}\n\t nop\n\tadd %l0, %o0, %l0\n"));
    }
    calls.push_str("\tret\n\t restore %l0, 0, %o0\n");
    t.write("big.s", &lib);
    t.write("calls.s", &calls);
    t.write(
        "main.c",
        r#"
#include <stdio.h>
long call_all(void);
int f0(void), f32763(void), f32764(void), f32900(void), f32999(void);
int (*const ptrs[])(void) = { f0, f32763, f32764, f32900, f32999 };
int main(void) {
    long s = call_all();
    for (int i = 0; i < 5; i++) s += 10 * ptrs[i]();
    printf("%ld\n", s);
    return 0;
}
"#,
    );
    let want: usize = (0..N).map(|i| i % 7).sum::<usize>()
        + 10 * [0, 32763, 32764, 32900, 32999]
            .iter()
            .map(|i| i % 7)
            .sum::<usize>();
    let want = format!("{want}\n");
    t.cc(&["-shared", "big.s", "-o", "libbig.so"]);
    for (exe, mode) in [("lazy", "-Wl,-z,lazy"), ("now", "-Wl,-z,now")] {
        t.cc(&[
            "-no-pie", mode, "main.c", "calls.s", "-L.", "-lbig", "-o", exe,
        ]);
        t.expect(exe, &want);
    }
    let (out, code) = t.run("lazy", &[("LD_BIND_NOT", "1")]);
    assert_eq!((out, code), (want, Some(0)));
    // A large entry's JMP_SLOT names its data word, with minus the
    // address of its `call` as the addend.
    let relocs = t.readelf(&["-r"], "lazy");
    let large = relocs
        .lines()
        .filter(|line| line.contains("R_SPARC_JMP_SLOT") && line.contains(" - "))
        .count();
    // Every import past the first 32764 is large.
    assert!((N - 32764..N).contains(&large), "{large} large entries");
}

#[test]
fn every_relocation_form_computes_its_value() {
    let (_, qemu) = require_tools!();
    let t = T::new(qemu);
    t.write("relocs.s", include_str!("fixtures/sparc64/relocs.s"));
    t.write("abs.s", include_str!("fixtures/sparc64/abs.s"));
    t.write("main.c", include_str!("fixtures/sparc64/relocs_main.c"));
    t.cc(&["-c", "relocs.s", "abs.s"]);
    for (exe, mode) in [("static", "-static"), ("dynamic", "-no-pie")] {
        t.cc(&[mode, "relocs.o", "abs.o", "main.c", "-o", exe]);
        t.expect(exe, "relocations ok\n");
    }
    // R_SPARC_OLO10's second addend rides in r_info, and -r keeps it.
    t.cc(&["-r", "relocs.o", "abs.o", "-o", "partial.o"]);
    let relocs = t.readelf(&["-r"], "partial.o");
    assert!(
        relocs
            .lines()
            .any(|line| line.contains("R_SPARC_OLO10") && line.ends_with("+ 18")),
        "{relocs}"
    );
    t.cc(&["-static", "partial.o", "main.c", "-o", "relinked"]);
    t.expect("relinked", "relocations ok\n");
}

#[test]
fn options_and_header_flags() {
    let (_, qemu) = require_tools!();
    let t = T::new(qemu);
    t.write("hello.c", HELLO);
    t.cc(&["-O2", "-c", "hello.c"]);
    t.cc(&["hello.o", "-Wl,-m,elf64_sparc", "-o", "emulated"]);
    t.expect("emulated", "sparc64 ok 41 1\n");
    // The loader adds the place to the addend: a value there would count
    // twice, so bald, like mold, will not write one.
    let error = t.fails(&["hello.o", "-Wl,--apply-dynamic-relocs", "-o", "bad"]);
    assert!(error.contains("may not be used on Sparc64"), "{error}");
    // The strictest memory model wins, as GNU ld decides it.
    t.write("tso.s", "\t.text\n\t.global tso\ntso:\tretl\n\t nop\n");
    t.cc(&["-c", "-Wa,-TSO", "tso.s"]);
    t.cc(&["hello.o", "tso.o", "-o", "tso"]);
    assert!(
        t.readelf(&["-h"], "tso")
            .contains("Flags:                             0x0")
    );
    // A little-endian byte order is not this target's.
    let error = t.fails(&["hello.o", "-Wl,-EL", "-o", "le"]);
    assert!(error.contains("-EL does not match"), "{error}");
}

/// The clang++ that stands in for the missing sparc64 g++, if it can
/// target sparc64 against the sysroot's libstdc++.
fn clang_cxx(t: &T) -> Option<PathBuf> {
    let libstdcxx = Path::new(SYSROOT).join("lib/libstdc++.so.6");
    if !libstdcxx.exists() {
        return None;
    }
    t.write(
        "probe.cc",
        "int probe() { try { throw 1; } catch (int) {} return 0; }\n",
    );
    Command::new("clang++")
        .args(cxx_flags())
        .args(["-c", "probe.cc", "-o", "probe.o"])
        .current_dir(t.dir.path())
        .output()
        .is_ok_and(|o| o.status.success())
        .then_some(libstdcxx)
}

fn cxx_flags() -> [&'static str; 3] {
    [
        "--target=sparc64-linux-gnu",
        "--sysroot=/usr/sparc64-linux-gnu",
        "-nostdinc++",
    ]
}

const THROWER: &str = r#"
struct Boom { int code; };
int thrower(int x) {
    if (x > 2) throw Boom{x * 7};
    return x;
}
"#;

const CATCHER: &str = r#"
extern "C" int printf(const char *, ...);
struct Boom { int code; };
int thrower(int x);
int foo1(int x) { return x * 7 + 3; }
int foo2(int x) { return x * 7 + 3; }
int main() {
    try {
        thrower(foo1(0) + foo2(0) - 1);
    } catch (const Boom &b) {
        printf("caught %d\n", b.code);
        return 0;
    }
    return 1;
}
"#;

#[test]
fn cxx_exceptions_unwind_across_a_library_and_through_gc_icf_and_relocatable_links() {
    let (_, qemu) = require_tools!();
    let t = T::new(qemu);
    let Some(libstdcxx) = clang_cxx(&t) else {
        eprintln!("skipping: no clang++ for sparc64 or no sysroot libstdc++");
        return;
    };
    let libstdcxx = libstdcxx.to_str().unwrap();
    t.write("thrower.cc", THROWER);
    t.write("catcher.cc", CATCHER);
    let clang = |args: &[&str]| {
        let out = Command::new("clang++")
            .args(cxx_flags())
            .args(args)
            .current_dir(t.dir.path())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    clang(&["-fPIC", "-O2", "-c", "thrower.cc", "-o", "thrower-pic.o"]);
    clang(&[
        "-g",
        "-O2",
        "-ffunction-sections",
        "-c",
        "thrower.cc",
        "catcher.cc",
    ]);
    t.cc(&["-shared", "thrower-pic.o", libstdcxx, "-o", "libthrower.so"]);
    t.cc(&["catcher.o", "-L.", "-lthrower", libstdcxx, "-o", "dso"]);
    t.expect("dso", "caught 35\n");
    t.cc(&[
        "thrower.o",
        "catcher.o",
        libstdcxx,
        "-Wl,--gc-sections,--icf=all,--build-id,--emit-relocs,--compress-debug-sections=zlib",
        "-o",
        "gc",
    ]);
    t.expect("gc", "caught 35\n");
    assert!(t.readelf(&["-n"], "gc").contains("Build ID"));
    assert!(t.readelf(&["-r"], "gc").contains("R_SPARC_WDISP30"));
    // A big-endian relocatable object that both linkers take back.
    t.cc(&["-r", "thrower.o", "catcher.o", "-o", "partial.o"]);
    assert!(t.readelf(&["-h"], "partial.o").contains("big endian"));
    t.cc(&["partial.o", libstdcxx, "-o", "relinked"]);
    t.expect("relinked", "caught 35\n");
    t.gnu(&["partial.o", libstdcxx, "-o", "gnu-relinked"]);
    t.expect("gnu-relinked", "caught 35\n");
}
