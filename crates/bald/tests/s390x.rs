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

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::cross::gnu_and_qemu;
use bald_test_support_base::fs::make_file_link;

const SYSROOT: &str = "/usr/s390x-linux-gnu";

fn tools() -> Option<(&'static str, &'static str)> {
    gnu_and_qemu("s390x-linux-gnu-gcc", &["qemu-s390x-static", "qemu-s390x"])
        .filter(|_| {
            Command::new("s390x-linux-gnu-g++")
                .arg("--version")
                .output()
                .is_ok_and(|o| o.status.success())
        })
        .filter(|_| Path::new(SYSROOT).join("lib/libc.a").exists())
}

macro_rules! require_tools {
    () => {
        match tools() {
            Some(tools) => tools,
            None => {
                eprintln!("skipping: no s390x-linux-gnu toolchain, sysroot or qemu-s390x");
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
    fn driver(&self, cxx: bool, bald: bool, args: &[&str]) -> Output {
        let mut cmd = Command::new(if cxx {
            "s390x-linux-gnu-g++"
        } else {
            "s390x-linux-gnu-gcc"
        });
        if bald {
            cmd.arg(format!("-B{}", self.path("bdir").display()));
        }
        cmd.current_dir(self.dir.path())
            .args(args)
            .output()
            .expect("run the cross compiler")
    }
    fn ok(&self, cxx: bool, bald: bool, args: &[&str]) {
        let out = self.driver(cxx, bald, args);
        assert!(
            out.status.success(),
            "{args:?} failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    fn cc(&self, args: &[&str]) {
        self.ok(false, true, args);
    }
    fn gnu(&self, args: &[&str]) {
        self.ok(false, false, args);
    }
    fn cxx(&self, args: &[&str]) {
        self.ok(true, true, args);
    }
    fn fails(&self, args: &[&str]) -> String {
        let out = self.driver(false, true, args);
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
        let out = Command::new("s390x-linux-gnu-readelf")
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

/// Dynamic relocations as (type, symbol) pairs, sorted: what the loader
/// will do, without the addresses.
fn relocations(t: &T, name: &str) -> Vec<String> {
    let mut out: Vec<String> = t
        .readelf(&["-r"], name)
        .lines()
        .filter(|line| line.contains("R_390_"))
        .map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let symbol = fields
                .get(4)
                .map_or("", |s| s.split('@').next().unwrap_or(""));
            format!("{} {symbol}", fields[2])
        })
        .collect();
    out.sort();
    out
}

const HELLO: &str = r#"
#include <stdio.h>
#include <stdlib.h>
static __thread int counter = 40;
int main(int argc, char **argv) {
    char *p = malloc(16);
    counter += argc;
    printf("s390x ok %d %d\n", counter, p != NULL);
    return 0;
}
"#;

#[test]
fn static_dynamic_and_position_independent_programs_run() {
    let (_, qemu) = require_tools!();
    let t = T::new(qemu);
    t.write("hello.c", HELLO);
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

const TLS: &str = r#"
extern __thread int ext;
__thread int gd_var = 3;
static __thread int ld_var = 4;
static __thread int ld_var2 = 40;
int f(void) { ext += 1; return ext + gd_var + ld_var + ld_var2; }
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
    let (_, qemu) = require_tools!();
    let t = T::new(qemu);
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
    t.ok(true, false, &["partial.o", "-o", "gnu-relinked"]);
    t.expect("gnu-relinked", "caught boom 41\n");
}

#[test]
fn script_data_is_big_endian_and_byte_order_options_must_agree() {
    let (_, qemu) = require_tools!();
    let t = T::new(qemu);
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
