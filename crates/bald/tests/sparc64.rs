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
use std::process::Command;

use bald_test_support_base::cross::Cross;

fn setup() -> Option<Cross> {
    Cross::glibc(
        "sparc64-linux-gnu-",
        &["qemu-sparc64-static", "qemu-sparc64"],
        "/usr/sparc64-linux-gnu",
        false,
        "skipping: no sparc64-linux-gnu toolchain, sysroot or qemu-sparc64",
    )
}

/// Symbolic dynamic relocations as sorted `type symbol` pairs. GNU ld pads
/// `.rela.dyn` with `R_SPARC_NONE` for the GOT slots of local addresses it
/// relaxes to arithmetic (bald fills them), and names an IFUNC's
/// PLT slot `R_SPARC_JMP_IREL` where bald has an `R_SPARC_IRELATIVE` GOT
/// slot; those are left out.
fn relocations(t: &Cross, name: &str) -> Vec<String> {
    let mut out: Vec<String> = t
        .dynamic_relocations(name, "R_SPARC_")
        .iter()
        .map(|r| r.split('@').next().unwrap_or("").to_string())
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

fn hello() -> String {
    include_str!("fixtures/glibc/hello_tls.c").replace("ARCH", "sparc64")
}

#[test]
fn static_dynamic_and_position_independent_programs_run() {
    let Some(t) = setup() else {
        return;
    };
    t.write("hello.c", &hello());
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
        pltgot.ends_with(&format!("{:#x}", t.section("pie", ".plt").expect(".plt").0)),
        "{pltgot}"
    );
    // An absolute address cannot go into a PIE.
    t.cc(&["-O2", "-fno-pic", "-c", "hello.c", "-o", "abs.o"]);
    let error = t.fails(&["-pie", "abs.o", "-o", "bad"]);
    assert!(error.contains("recompile with -fPIC"), "{error}");
}

const LIB: &str = include_str!("fixtures/glibc/dso_lib.c");

const MAIN: &str = include_str!("fixtures/glibc/dso_main.c");

const MAIN_OUT: &str = "113 42 77 100 5 11 1 9\n6 113\n";

#[test]
fn shared_libraries_bind_eagerly_and_lazily_and_match_gnu_ld() {
    let Some(t) = setup() else {
        return;
    };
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
    let Some(t) = setup() else {
        return;
    };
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

const TLS: &str = r"
__thread int gd_var = 3;
static __thread int ld_var = 4;
static __thread int ld_var2 = 40;
int bump_ext(void);
int f(void) { return bump_ext() + gd_var + ld_var + ld_var2; }
";

const TLS_EXT: &str = r"
extern __thread int ext;
int bump_ext(void) { return ++ext; }
";

const TLS_MAIN: &str = include_str!("fixtures/glibc/tls_threads.c");

#[test]
fn every_tls_model_links_statically_dynamically_and_in_a_library() {
    let Some(t) = setup() else {
        return;
    };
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
    let Some(t) = setup() else {
        return;
    };
    t.write(
        "ifunc.c",
        r#"
#include <stdio.h>
static int a(void) { return 5; }
static int b(void) { return 6; }
static int use_b;
static void *pick(void) { void *p = (void *)(use_b ? (void *)b : (void *)a); __asm__("" : "+r"(p)); return p; }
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
    let Some(t) = setup() else {
        return;
    };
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
    let Some(t) = setup() else {
        return;
    };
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
    let Some(t) = setup() else {
        return;
    };
    t.write("hello.c", &hello());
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
fn clang_cxx(t: &Cross) -> Option<PathBuf> {
    let libstdcxx = Path::new(t.sysroot).join("lib/libstdc++.so.6");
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

const THROWER: &str = r"
struct Boom { int code; };
int thrower(int x) {
    if (x > 2) throw Boom{x * 7};
    return x;
}
";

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
    let Some(t) = setup() else {
        return;
    };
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

/// `R_SPARC_SIZE32` (and `SIZE64`) is the size of the symbol's definition, wherever that
/// is: this object, another one, a common symbol, or a shared library's
/// `.dynsym` (mold's static value; GNU ld 2.42 writes the address, and
/// refuses a library's symbol).
#[test]
fn size32_is_the_size_of_the_definition_wherever_it_lives() {
    let Some(t) = setup() else {
        return;
    };
    t.write(
        "szlib.s",
        ".data\n.globl dsovar\n.type dsovar,#object\n.size dsovar, 24\ndsovar: .skip 24\n",
    );
    t.write(
        "szother.s",
        ".data\n.globl other\n.type other,#object\n.size other, 12\nother: .skip 12\n",
    );
    t.write(
        "szmain.s",
        ".data\n.globl own\n.type own,#object\n.size own, 40\nown: .skip 40\n\
         .comm common_obj, 20, 8\n\
         .globl sizes\nsizes: .word 0, 0, 0, 0, 0\n\
         .reloc sizes, R_SPARC_SIZE32, own\n\
         .reloc sizes+4, R_SPARC_SIZE32, other\n\
         .reloc sizes+8, R_SPARC_SIZE32, other+2\n\
         .reloc sizes+12, R_SPARC_SIZE32, common_obj\n\
         .reloc sizes+16, R_SPARC_SIZE32, dsovar\n\
         .align 8\n.globl sizes64\nsizes64: .xword 0, 0\n\
         .reloc sizes64, R_SPARC_SIZE64, own+1\n\
         .reloc sizes64+8, R_SPARC_SIZE64, dsovar\n",
    );
    t.write(
        "szcheck.c",
        "#include <stdio.h>\nextern int sizes[]; extern long sizes64[];\nint main(void) {\n\
         printf(\"%d %d %d %d %d %ld %ld\\n\", sizes[0], sizes[1], sizes[2], sizes[3], sizes[4],\n\
         sizes64[0], sizes64[1]);\n\
         return 0; }\n",
    );
    t.cc(&["-c", "szlib.s", "szother.s", "szmain.s"]);
    t.cc(&["-shared", "szlib.o", "-o", "libsz.so"]);
    for (exe, mode) in [("sznopie", "-no-pie"), ("szpie", "-pie")] {
        t.cc(&[
            mode,
            "-fPIE",
            "szcheck.c",
            "szmain.o",
            "szother.o",
            "-L.",
            "-lsz",
            "-o",
            exe,
        ]);
        t.expect(exe, "40 12 14 20 24 41 24\n");
    }
}

/// A `GOTDATA_OP` load relaxes only where `%hix`/`%lox` reach the value
/// ([-2^32, 2^32) from the GOT, or absolute): a symbol 4 GiB past the GOT,
/// or an absolute one above 32 bits, keeps its GOT load, as GNU ld keeps
/// it, instead of a truncated `add`/`mov`.
#[test]
fn gotdata_loads_beyond_reach_keep_their_got_slot() {
    let Some(t) = setup() else {
        return;
    };
    t.write(
        "gdop.s",
        ".text\n.globl _start\n_start:\n\
         sethi %pc22(_GLOBAL_OFFSET_TABLE_-4), %l7\n\
         add %l7, %pc10(_GLOBAL_OFFSET_TABLE_+4), %l7\n\
         sethi %gdop_hix22(far), %g1\nxor %g1, %gdop_lox10(far), %g1\n\
         ldx [%l7+%g1], %g1, %gdop(far)\n\
         sethi %gdop_hix22(absv), %g3\nxor %g3, %gdop_lox10(absv), %g3\n\
         ldx [%l7+%g3], %g3, %gdop(absv)\n\
         sethi %gdop_hix22(near), %g2\nxor %g2, %gdop_lox10(near), %g2\n\
         ldx [%l7+%g2], %g2, %gdop(near)\n\
         .globl absv\nabsv = 0x123456789\n\
         .data\n.globl near\nnear: .xword 1\n\
         .section .bss\n.space 0x110000000\n.globl far\nfar: .skip 8\n",
    );
    t.tool("as", &["-Av9", "-64", "gdop.s", "-o", "gdop.o"]);
    t.bald_ok(&["-m", "elf64_sparc", "-pie", "gdop.o", "-o", "gdop"]);
    let code = t.view("objdump", &["-d"], "gdop");
    for load in ["ldx  [ %l7 + %g1 ], %g1", "ldx  [ %l7 + %g3 ], %g3"] {
        assert!(code.contains(load), "{code}");
    }
    assert!(code.contains("add  %l7, %g2, %g2"), "{code}");
    // far's slot is the loader's to fill; absv's holds the constant.
    let far = t.symbol("gdop", "far").unwrap();
    let relocs = t.readelf(&["-r"], "gdop");
    assert!(
        relocs.lines().any(|line| line.contains("R_SPARC_RELATIVE")
            && line.trim_end().ends_with(&format!(" {far:x}"))),
        "{relocs}"
    );
}

/// `%pc22` must reach its target in 32 bits and `%h44` must name an address
/// below 2^44: past either, the link fails as GNU ld's does instead of
/// truncating.
#[test]
fn pc22_and_h44_out_of_range_are_refused() {
    let Some(t) = setup() else {
        return;
    };
    t.write(
        "pc22.s",
        ".text\n.globl _start\n_start:\nsethi %pc22(var), %g3\nor %g3, %pc10(var), %g3\n\
         .data\n.globl var\nvar: .xword 1\n",
    );
    t.write(
        "h44.s",
        ".text\n.globl _start\n_start:\nsethi %h44(var), %g2\nor %g2, %m44(var), %g2\n\
         sllx %g2, 12, %g2\nor %g2, %l44(var), %g2\n\
         .data\n.globl var\nvar: .xword 1\n",
    );
    for (name, data, refused) in [
        ("pc22", "0x10000000", None),
        ("pc22", "0x110000000", Some("R_SPARC_PC22")),
        ("h44", "0x80000000000", None),
        ("h44", "0x100000000000", Some("R_SPARC_H44")),
    ] {
        let object = format!("{name}.o");
        t.tool("as", &["-Av9", "-64", &format!("{name}.s"), "-o", &object]);
        let out = t.bald(&["-m", "elf64_sparc", "-Tdata", data, &object, "-o", name]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        match refused {
            None => assert!(out.status.success(), "{name} at {data}: {stderr}"),
            Some(rtype) => assert!(
                !out.status.success() && stderr.contains(rtype) && stderr.contains("out of range"),
                "{name} at {data}: {stderr}"
            ),
        }
    }
}

const FORCED_UNWIND: &str = include_str!("fixtures/glibc/eh_forced_unwind.c");

/// Non-PIC code names its personality routine in the CIE by absolute
/// address (`R_SPARC_UA64`). Imported from libgcc_s, it needs a canonical
/// PLT entry for that address; the field used to be written as zero, and
/// the cleanup never ran.
#[test]
fn non_pic_personality_pointers_reach_imported_routines() {
    let Some(t) = setup() else {
        return;
    };
    t.write("unwind.c", FORCED_UNWIND);
    t.cc(&[
        "-O2",
        "-fno-pie",
        "-no-pie",
        "-fexceptions",
        "-shared-libgcc",
        "unwind.c",
        "-o",
        "unwind",
        "-lgcc_s",
    ]);
    t.expect("unwind", "cleanup 7\nend of stack\n");
}

/// Local-dynamic code reaches a variable at its offset in this module's TLS
/// block (`R_SPARC_TLS_LDO_HIX22`), which a thread-local another module
/// defines does not have: GNU ld refuses such an executable ("unresolvable
/// R_SPARC_TLS_LDO_HIX22 relocation"), where bald linked it. A library may
/// name an import, and the same object links once the variable is the
/// module's own.
#[test]
fn local_dynamic_offset_of_another_modules_thread_local_is_refused() {
    let Some(t) = setup() else {
        return;
    };
    t.write("def.c", "__thread int c = 100;\n");
    t.write(
        "ld.c",
        "extern __thread int c;\nint get(void) { return c; }\n",
    );
    t.cc(&["-O2", "-fPIC", "-c", "def.c", "-o", "def.o"]);
    t.cc(&[
        "-O2",
        "-fPIC",
        "-ftls-model=local-dynamic",
        "-c",
        "ld.c",
        "-o",
        "ld.o",
    ]);
    t.bald_ok(&["-shared", "def.o", "-o", "libdef.so"]);
    // A library may name an import, as GNU ld lets it.
    t.bald_ok(&["-shared", "ld.o", "-o", "libld.so"]);
    let refused = t.bald(&["-e", "get", "ld.o", "libdef.so", "-o", "exe"]);
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        !refused.status.success()
            && stderr.contains("unresolvable R_SPARC_TLS_LDO_HIX22 relocation against symbol `c`"),
        "{stderr}"
    );
    t.bald_ok(&["-shared", "ld.o", "def.o", "-o", "libboth.so"]);
}
