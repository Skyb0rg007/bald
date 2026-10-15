//! s390x tests: bald's first big-endian target.
//!
//! Where the host has `s390x-linux-gnu-gcc` and `qemu-s390x`, these link real
//! glibc C and C++ programs with bald (as the compiler driver's `ld`) and run
//! them: static, static PIE, dynamic, PIE, lazy and eager binding, shared
//! libraries both ways round with GNU ld, every TLS model and its
//! relaxations, IFUNC, and C++ exceptions unwinding across a library. Beside
//! running, the images are read back with the cross binutils — which reject
//! a table in the wrong byte order — and compared with GNU ld's. Every test
//! skips cleanly when the toolchain or the emulator is missing.

use bald_test_support_base::cross::{Cross, Ld};

fn setup() -> Option<Cross> {
    Cross::glibc(
        "s390x-linux-gnu-",
        &["qemu-s390x-static", "qemu-s390x"],
        "/usr/s390x-linux-gnu",
        true,
        "skipping: no s390x-linux-gnu toolchain, sysroot or qemu-s390x",
    )
}

/// Dynamic relocations as sorted `type symbol` pairs, without versions.
fn relocations(t: &Cross, name: &str) -> Vec<String> {
    let mut out: Vec<String> = t
        .dynamic_relocations(name, "R_390_")
        .iter()
        .map(|r| r.split('@').next().unwrap_or("").to_string())
        .collect();
    out.sort();
    out
}

fn hello() -> String {
    include_str!("fixtures/glibc/hello_tls.c").replace("ARCH", "s390x")
}

#[test]
fn static_dynamic_and_position_independent_programs_run() {
    let Some(t) = setup() else {
        return;
    };
    t.write("hello.c", &hello());
    for (exe, mode) in [
        ("static", "-static"),
        ("static-pie", "-static-pie"),
        ("nopie", "-no-pie"),
        ("pie", "-pie"),
    ] {
        t.cc(&[mode, "-O2", "hello.c", "-o", exe]);
        t.expect(exe, "s390x ok 41 1\n");
    }
    let header = t.readelf(&["-h"], "nopie");
    assert!(header.contains("big endian"), "{header}");
    assert!(header.contains("IBM S/390"), "{header}");
    // GNU ld's text-segment start for a fixed-position s390x executable.
    assert!(t.readelf(&["-l"], "nopie").contains("0x0000000001000000"));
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
        t.cc(&[mode, "-O2", "main.c", "-L.", "-ll", "-o", exe]);
        t.expect(exe, MAIN_OUT);
    }
    // Every call through PLT0 and the resolver, not just the first.
    let (out, code) = t.run("lazy", &[("LD_BIND_NOT", "1")]);
    assert_eq!((out.as_str(), code), (MAIN_OUT, Some(0)));
    // s390x's SysV hash table has eight-byte words, and says so.
    assert!(
        t.readelf(&["-S"], "sysv")
            .lines()
            .any(|line| line.contains(" .hash ") && line.contains(" 08 ")),
        "{}",
        t.readelf(&["-S"], "sysv")
    );
    // The same objects through GNU ld: identical dynamic relocations.
    t.gnu(&["-fPIC", "-shared", "-O2", "lib.c", "-o", "libgnu.so"]);
    t.gnu(&["-O2", "main.c", "-L.", "-ll", "-o", "gnu"]);
    assert_eq!(relocations(&t, "libl.so"), relocations(&t, "libgnu.so"));
    assert_eq!(relocations(&t, "pie"), relocations(&t, "gnu"));
    // And each linker's library under the other's program.
    t.expect("gnu", MAIN_OUT);
    std::fs::copy(t.path("libgnu.so"), t.path("libl.so")).unwrap();
    t.expect("pie", MAIN_OUT);
}

const TLS: &str = include_str!("fixtures/glibc/tls_ext.c");

const TLS_MAIN: &str = include_str!("fixtures/glibc/tls_threads.c");

#[test]
fn every_tls_model_links_statically_dynamically_and_in_a_library() {
    let Some(t) = setup() else {
        return;
    };
    t.write("tls.c", TLS);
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
        let object = format!("{model}.o");
        let flag = format!("-ftls-model={model}");
        t.cc(&["-O2", pic, &flag, "-c", "tls.c", "-o", &object]);
        // In an executable, general- and local-dynamic relax: in a static
        // one __tls_get_offset from libc.a would abort.
        for mode in ["-static", "-static-pie", "-no-pie", "-pie"] {
            let exe = format!("{model}{mode}");
            t.cc(&[mode, &object, "main.o", "def.o", "-o", &exe, "-lpthread"]);
            t.expect(&exe, "1048 1048\n");
        }
        if model != "local-exec" {
            // Kept in a library: DTPMOD/DTPOFF and TPOFF for the loader.
            let lib = format!("lib{}.so", model.replace('-', ""));
            t.cc(&["-shared", &object, "-o", &lib]);
            let exe = format!("{model}-dso");
            let name = format!("-l{}", model.replace('-', ""));
            t.cc(&["main.o", "-L.", &name, "-ldef", "-o", &exe, "-lpthread"]);
            let want = if model == "local-dynamic" {
                // `ext` forced local-dynamic names this library's block,
                // as GNU ld's output does too.
                "48 48\n"
            } else {
                "1048 1048\n"
            };
            t.expect(&exe, want);
        }
    }
    let relocs = relocations(&t, "libglobaldynamic.so");
    assert!(
        relocs.iter().any(|r| r.starts_with("R_390_TLS_DTPMOD")),
        "{relocs:?}"
    );
    assert!(
        relocs.iter().any(|r| r.starts_with("R_390_TLS_DTPOFF ext")),
        "{relocs:?}"
    );
}

const THROWER: &str = r#"
#include <stdexcept>
#include <string>
void thrower(int x) { if (x) throw std::runtime_error("boom " + std::to_string(x)); }
"#;

const CATCHER: &str = r#"
#include <cstdio>
#include <map>
#include <stdexcept>
#include <string>
void thrower(int);
int foo1(int x) { return x * 7 + 3; }
int foo2(int x) { return x * 7 + 3; }
int main() {
    std::map<std::string, int> m;
    m["b"] = foo1(2) + foo2(3);
    try { thrower(m["b"]); } catch (const std::exception &e) { std::printf("caught %s\n", e.what()); }
    return 0;
}
"#;

#[test]
fn cxx_exceptions_unwind_across_a_library_and_through_gc_icf_and_relocatable_links() {
    let Some(t) = setup() else {
        return;
    };
    t.write("thrower.cc", THROWER);
    t.write("catcher.cc", CATCHER);
    t.cxx(&[
        "-fPIC",
        "-shared",
        "-O2",
        "thrower.cc",
        "-o",
        "libthrower.so",
    ]);
    t.cxx(&["-O2", "catcher.cc", "-L.", "-lthrower", "-o", "dso"]);
    t.expect("dso", "caught boom 41\n");
    t.cxx(&[
        "-g",
        "-O2",
        "-ffunction-sections",
        "-c",
        "thrower.cc",
        "catcher.cc",
    ]);
    t.cxx(&["-static", "thrower.o", "catcher.o", "-o", "static"]);
    t.expect("static", "caught boom 41\n");
    t.cxx(&[
        "thrower.o",
        "catcher.o",
        "-Wl,--gc-sections,--icf=all,--build-id,--emit-relocs,--compress-debug-sections=zlib",
        "-o",
        "gc",
    ]);
    t.expect("gc", "caught boom 41\n");
    assert!(t.readelf(&["-n"], "gc").contains("Build ID"));
    assert!(t.readelf(&["-r"], "gc").contains("R_390_PC32DBL"));
    // A big-endian relocatable object that both linkers take back.
    t.cc(&["-r", "thrower.o", "catcher.o", "-o", "partial.o"]);
    assert!(t.readelf(&["-h"], "partial.o").contains("big endian"));
    t.cxx(&["partial.o", "-o", "relinked"]);
    t.expect("relinked", "caught boom 41\n");
    t.ok("g++", Ld::Gnu, &["partial.o", "-o", "gnu-relinked"]);
    t.expect("gnu-relinked", "caught boom 41\n");
}

#[test]
fn script_data_is_big_endian_and_byte_order_options_must_agree() {
    let Some(t) = setup() else {
        return;
    };
    t.write(
        "data.lds",
        "SECTIONS { .mydata : { mydata = .; BYTE(0x11) SHORT(0x2233) LONG(0x44556677) \
         QUAD(0x8899aabbccddeeff) } }\nINSERT AFTER .data;\n",
    );
    t.write(
        "data.c",
        "#include <stdio.h>\nextern unsigned char mydata[];\nint main(void){ for (int i = 0; \
         i < 15; i++) printf(\"%02x\", mydata[i]); printf(\"\\n\"); return 0; }\n",
    );
    t.cc(&["data.c", "-Wl,-T,data.lds", "-Wl,-EB", "-o", "data"]);
    t.expect("data", "112233445566778899aabbccddeeff\n");
    let error = t.fails(&["data.c", "-Wl,-T,data.lds", "-Wl,-EL", "-o", "le"]);
    assert!(error.contains("-EL does not match"), "{error}");
}

/// A PC-relative reference to an absolute symbol cannot be carried out in a
/// PIE (it would land at the load address plus the value): refused, as GNU
/// ld and lld do. A position-dependent executable takes it.
#[test]
fn pc_relative_reference_to_absolute_symbol_is_refused_in_pie() {
    let Some(t) = setup() else {
        return;
    };
    t.write(
        "abs.s",
        ".text\n.globl f\nf: larl %r2, abs1\nbr %r14\n.globl abs1\nabs1 = 0x5000\n",
    );
    t.tool("as", &["abs.s", "-o", "abs.o"]);
    let refused = t.bald(&["-pie", "-e", "f", "abs.o", "-o", "pie"]);
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        !refused.status.success()
            && stderr.contains("R_390_PC32DBL cannot refer to absolute symbol `abs1`"),
        "{stderr}"
    );
    t.bald_ok(&["-e", "f", "abs.o", "-o", "nopie"]);
}

/// Fields GCC and hand-written assembly put in front of an import: the
/// address `larl %rN, f@PLT` takes in a fixed-position executable is the
/// canonical PLT entry the library sees too (GNU ld's), `R_390_PLT32` is
/// PC-relative like `R_390_PLT64`, `R_390_GOTPLTENT` reaches a slot holding
/// the function, and the 24-bit field of `bprp` fills the instruction's last
/// three bytes, not the next instruction's first.
#[test]
fn function_addresses_and_plt_relative_fields_reach_the_import() {
    let Some(t) = setup() else {
        return;
    };
    t.write(
        "lib.c",
        "int f(void) { return 7; }\nvoid *lib_addr(void) { return (void *)f; }\n",
    );
    t.write(
        "main.c",
        r#"#include <stdio.h>
int f(void); void *lib_addr(void); void *got_f(void); void *near(void);
extern int rel; extern long rel64;
asm(".data\n.globl rel, rel64\nrel: .long f@PLT - .\nrel64: .quad f@PLT - .\n"
    ".text\n.globl got_f\ngot_f: lgrl %r2, f@GOTPLT\nbr %r14\n"
    ".globl near\nnear: bprp 15, 1f, 2f\n1: larl %r2, 2f\nbr %r14\n2: br %r14\n");
int main(void) {
  int (*p)(void) = (int (*)(void))((char *)&rel + rel);
  int (*q)(void) = (int (*)(void))((char *)&rel64 + rel64);
  int (*g)(void) = (int (*)(void))got_f();
  printf("%d %d %d %d %d\n", lib_addr() == (void *)f, p(), q(), g(), near() != 0);
  return 0;
}
"#,
    );
    t.cc(&["-fPIC", "-shared", "-O2", "lib.c", "-o", "libl.so"]);
    for mode in ["-no-pie", "-pie"] {
        let exe = format!("main{mode}");
        t.cc(&[
            "-march=zEC12",
            "-O2",
            mode,
            "main.c",
            "-L.",
            "-ll",
            "-o",
            &exe,
        ]);
        t.expect(&exe, "1 7 7 7 1\n");
    }
}

const FORCED_UNWIND: &str = include_str!("fixtures/glibc/eh_forced_unwind.c");

/// Non-PIC code names its personality routine in the CIE by absolute
/// address (`R_390_64`). Imported from libstdc++ or libgcc_s, it needs a
/// canonical PLT entry for that address; the field used to be written as
/// zero, and every throw terminated.
#[test]
fn non_pic_personality_pointers_reach_imported_routines() {
    let Some(t) = setup() else {
        return;
    };
    t.write("throw.cc", "#include <cstdio>\n#include <stdexcept>\nint main() {\n  try { throw std::runtime_error(\"x\"); } catch (const std::exception &e) { std::printf(\"caught %s\\n\", e.what()); }\n  try { throw 5; } catch (int i) { std::printf(\"int %d\\n\", i); }\n}\n");
    t.cxx(&["-O2", "-fno-pie", "-no-pie", "throw.cc", "-o", "throw"]);
    t.expect("throw", "caught x\nint 5\n");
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

const FREESTANDING_TLS: &str = r#"
extern __thread int v;
static __thread int w = 2;
static long block[8];
__attribute__((noinline)) int *v_addr(void) { return &v; }
__attribute__((noinline)) int *w_addr(void) { return &w; }
void _start(void) {
    unsigned long tp = (unsigned long)&block[8];
    __asm__ volatile("sar %%a1, %0\n\tsrlg %0, %0, 32\n\tsar %%a0, %0" : "+r"(tp));
    *v_addr() = 7;
    *w_addr() = 5;
    register long code __asm__("r2") = v + w + (block[7] >> 32) + (int)block[7];
    register long nr __asm__("r1") = 1;
    __asm__ volatile("svc 0" : : "r"(code), "r"(nr));
    for (;;) {}
}
__thread int v = 1;
"#;

/// A freestanding static program's general- and local-dynamic calls relax,
/// so no `__tls_get_offset` need exist, as in lld. Clang writes
/// each call's `R_390_PLT32DBL` before its `R_390_TLS_GDCALL` marker. The
/// program points the thread pointer past a block of its own and exits with
/// what it stored there. Needs only Clang and qemu, not the glibc toolchain.
#[test]
fn relaxed_tls_calls_need_no_tls_get_offset() {
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name);
    std::fs::write(path("free.c"), FREESTANDING_TLS).unwrap();
    let compiled = std::process::Command::new("clang")
        .args([
            "--target=s390x-linux-gnu",
            "-O2",
            "-fPIC",
            "-ffreestanding",
            "-c",
        ])
        .arg(path("free.c"))
        .arg("-o")
        .arg(path("free.o"))
        .output();
    let Some(qemu) = ["qemu-s390x-static", "qemu-s390x"]
        .into_iter()
        .find(|qemu| {
            std::process::Command::new(qemu)
                .arg("--version")
                .output()
                .is_ok_and(|out| out.status.success())
        })
    else {
        eprintln!("skipping: no qemu-s390x");
        return;
    };
    if !compiled.is_ok_and(|out| out.status.success()) {
        eprintln!("skipping: clang's s390x target unavailable");
        return;
    }
    let linked = std::process::Command::new(env!("CARGO_BIN_EXE_bald"))
        .env("BALD_CACHE", "0")
        .args(["--no-fork", "-static", "-o"])
        .arg(path("free"))
        .arg(path("free.o"))
        .output()
        .unwrap();
    assert!(linked.status.success(), "{linked:?}");
    let ran = std::process::Command::new(qemu)
        .arg(path("free"))
        .output()
        .unwrap();
    // v and w fill the block's last eight bytes, below the thread pointer.
    assert_eq!(ran.status.code(), Some(24), "{ran:?}");
}

/// Local-dynamic code reaches a variable at its offset in this module's TLS
/// block (`R_390_TLS_LDO64`), which a thread-local another module defines
/// does not have: GNU ld refuses such an executable ("unresolvable
/// R_390_TLS_LDO64 relocation"), where bald linked it and the program read
/// another word. A library may name an import, and the same object links
/// once the variable is the module's own.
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
            && stderr.contains("unresolvable R_390_TLS_LDO64 relocation against symbol `c`"),
        "{stderr}"
    );
    t.bald_ok(&["-shared", "ld.o", "def.o", "-o", "libboth.so"]);
}
