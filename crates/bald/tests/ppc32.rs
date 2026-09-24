//! 32-bit PowerPC (powerpc-linux-gnu: big-endian ELFCLASS32, RELA, the
//! secure-PLT SysV ABI) tests.
//!
//! Where the host has `powerpc-linux-gnu-gcc` and `qemu-ppc`, these link real
//! glibc C programs with bald (as the compiler driver's `ld`) and run them:
//! static, dynamic and PIE executables, shared libraries built `-fpic` (GOT
//! through r30 = `_GLOBAL_OFFSET_TABLE_`) and `-fPIC` (per-object `.got2`
//! tables), eager and lazy binding, every TLS model, IFUNC, inline PLT
//! calls (`-mlongcall`, `-fno-plt`), range-extension thunks, and forced
//! unwinding (`pthread_exit`) through a library's and the executable's
//! cleanup frames. The same objects go through GNU ld (and mold, when its
//! reference binary is present) where a structural comparison says more
//! than a program's output. Every test skips cleanly when the toolchain or
//! the emulator is missing. (Debian ships no powerpc `g++`, so C++ is not
//! linked here; the unwinding tests run the same `.eh_frame`/LSDA/
//! personality machinery.)

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::cross::gnu_and_qemu;
use bald_test_support_base::fs::make_file_link;

const SYSROOT: &str = "/usr/powerpc-linux-gnu";

fn tools() -> Option<(&'static str, &'static str)> {
    gnu_and_qemu("powerpc-linux-gnu-gcc", &["qemu-ppc-static", "qemu-ppc"])
        .filter(|_| Path::new(SYSROOT).join("lib/libc.a").exists())
}

macro_rules! require_tools {
    () => {
        match tools() {
            Some(tools) => tools,
            None => {
                eprintln!("skipping: no powerpc-linux-gnu toolchain, sysroot or qemu-ppc");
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
    /// A directory whose `ld` is mold, when the reference binary exists.
    fn mold_dir(&self) -> Option<PathBuf> {
        let mold = std::env::var_os("BALD_MOLD")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/dev/shm/bald-mold-attribution-build/release/mold"));
        if !mold.exists() {
            return None;
        }
        let dir = self.path("molddir");
        if !dir.exists() {
            std::fs::create_dir_all(&dir).unwrap();
            make_file_link(&mold, dir.join("ld")).unwrap();
        }
        Some(dir)
    }
    /// Run the cross compiler driver with `ld` as its linker: "bald",
    /// "mold" or GNU ld (anything else).
    fn driver(&self, ld: &str, args: &[&str]) -> Output {
        let mut cmd = Command::new("powerpc-linux-gnu-gcc");
        match ld {
            "bald" => {
                cmd.arg(format!("-B{}", self.path("bdir").display()));
            }
            "mold" => {
                cmd.arg(format!("-B{}", self.mold_dir().unwrap().display()));
            }
            _ => {}
        }
        cmd.current_dir(self.dir.path())
            .args(args)
            .output()
            .expect("run the cross compiler")
    }
    fn ok(&self, ld: &str, args: &[&str]) {
        let out = self.driver(ld, args);
        assert!(
            out.status.success(),
            "{ld}: {args:?} failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    fn cc(&self, args: &[&str]) {
        self.ok("bald", args);
    }
    fn gnu(&self, args: &[&str]) {
        self.ok("gnu", args);
    }
    fn fails(&self, args: &[&str]) -> String {
        let out = self.driver("bald", args);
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
        let out = Command::new("powerpc-linux-gnu-readelf")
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
/// will do, without the addresses. GNU ld calls `__tls_get_addr_opt`, its
/// own optimization of `__tls_get_addr`.
fn relocations(t: &T, name: &str) -> Vec<String> {
    let mut out: Vec<String> = t
        .readelf(&["-r"], name)
        .lines()
        .filter(|line| line.contains("R_PPC_"))
        .map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let symbol = fields
                .get(4)
                .map_or("", |s| s.split('@').next().unwrap_or(""));
            let symbol = if symbol == "__tls_get_addr_opt" {
                "__tls_get_addr"
            } else {
                symbol
            };
            format!("{} {symbol}", fields[2])
        })
        .collect();
    out.sort();
    out
}

/// A shared object's non-local dynamic symbols as sorted (type, binding,
/// name) triples.
fn dynamic_symbols(t: &T, name: &str) -> Vec<String> {
    let mut out: Vec<String> = t
        .readelf(&["--dyn-syms"], name)
        .lines()
        .filter_map(|line| {
            let w: Vec<&str> = line.split_whitespace().collect();
            (w.len() >= 8 && w[0].ends_with(':') && w[4] != "LOCAL").then(|| {
                let name = w[7].replace("__tls_get_addr_opt@GLIBC_2.22", "__tls_get_addr");
                let name = name.split('@').next().unwrap_or("").to_string();
                format!("{} {} {name}", w[3], w[4])
            })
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
    printf("ppc32 ok %d %d\n", counter, p != NULL);
    return 0;
}
"#;

#[test]
fn static_dynamic_and_position_independent_programs_run() {
    let (_, qemu) = require_tools!();
    let t = T::new(qemu);
    t.write("hello.c", HELLO);
    for (exe, mode) in [("static", "-static"), ("nopie", "-no-pie"), ("pie", "-pie")] {
        t.cc(&[mode, "-fPIE", "-O2", "hello.c", "-o", exe]);
        t.expect(exe, "ppc32 ok 41 1\n");
    }
    let header = t.readelf(&["-h"], "nopie");
    assert!(header.contains("big endian"), "{header}");
    assert!(header.contains("ELF32"), "{header}");
    assert!(header.contains("PowerPC"), "{header}");
    // GNU ld's text-segment start for a fixed-position ppc32 executable,
    // and its 64 KiB segment alignment.
    let segments = t.readelf(&["-l"], "nopie");
    assert!(segments.contains("0x10000000"), "{segments}");
    assert!(segments.contains("0x10000"), "{segments}");
    // The secure PLT: DT_PLTGOT names the first slot, DT_PPC_GOT the three
    // words before it.
    let dynamic = t.readelf(&["-d"], "nopie");
    assert!(dynamic.contains("(PPC_GOT)"), "{dynamic}");
    // `-m` names the target; a byte order that is not the target's is not.
    t.cc(&["-Wl,-m,elf32ppclinux", "hello.c", "-o", "emulation"]);
    t.expect("emulation", "ppc32 ok 41 1\n");
    let error = t.fails(&["hello.c", "-Wl,-EL", "-o", "le"]);
    assert!(error.contains("-EL does not match"), "{error}");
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
fn shared_libraries_bind_eagerly_and_lazily_and_match_gnu_ld_and_mold() {
    let (_, qemu) = require_tools!();
    let t = T::new(qemu);
    t.write("lib.c", LIB);
    t.write("main.c", MAIN);
    // `-fpic` reaches the GOT from r30 = `_GLOBAL_OFFSET_TABLE_`; `-fPIC`
    // keeps per-object `.got2` tables and calls with a PLTREL24 addend.
    for pic in ["-fpic", "-fPIC"] {
        t.cc(&[pic, "-shared", "-O2", "lib.c", "-o", "libl.so"]);
        for (exe, mode) in [
            ("nopie", &["-no-pie"][..]),
            ("pie", &["-fPIE", "-pie"]),
            ("now", &["-Wl,-z,now"]),
            ("lazy", &["-Wl,-z,lazy"]),
            ("sysv", &["-Wl,--hash-style=sysv"]),
            ("both", &["-Wl,--hash-style=both"]),
        ] {
            let mut args = mode.to_vec();
            args.extend([pic, "-O2", "main.c", "-L.", "-ll", "-o", exe]);
            t.cc(&args);
            t.expect(exe, MAIN_OUT);
        }
        // Every call through the PLT header and the resolver, not just the
        // first.
        let (out, code) = t.run("lazy", &[("LD_BIND_NOT", "1")]);
        assert_eq!((out.as_str(), code), (MAIN_OUT, Some(0)), "{pic}");
        // The same objects through GNU ld: identical dynamic relocations
        // and symbols, and each linker's library under the other's program.
        t.gnu(&[pic, "-shared", "-O2", "lib.c", "-o", "libgnu.so"]);
        t.gnu(&[
            "-fPIE",
            "-pie",
            pic,
            "-O2",
            "main.c",
            "libgnu.so",
            "-o",
            "gnu",
        ]);
        t.cc(&[
            "-fPIE",
            "-pie",
            pic,
            "-O2",
            "main.c",
            "libgnu.so",
            "-o",
            "pie-gnu-lib",
        ]);
        assert_eq!(relocations(&t, "libl.so"), relocations(&t, "libgnu.so"));
        assert_eq!(
            dynamic_symbols(&t, "libl.so"),
            dynamic_symbols(&t, "libgnu.so")
        );
        t.expect("pie-gnu-lib", MAIN_OUT);
        std::fs::copy(t.path("libl.so"), t.path("libgnu.so")).unwrap();
        t.expect("gnu", MAIN_OUT);
    }
    // A PIE's `.got2` words take symbolic relocations, as GNU ld's and
    // mold's do, rather than copies or canonical PLT entries.
    let relocs = relocations(&t, "pie");
    assert!(
        relocs.contains(&"R_PPC_ADDR32 lib_data".to_string()),
        "{relocs:?}"
    );
    assert!(
        !relocs.iter().any(|r| r.starts_with("R_PPC_COPY")),
        "{relocs:?}"
    );
    // A fixed-position executable's half-address references copy the data.
    t.cc(&[
        "-fno-pic", "-no-pie", "-O2", "main.c", "-L.", "-ll", "-o", "abs",
    ]);
    t.expect("abs", MAIN_OUT);
    let relocs = relocations(&t, "abs");
    assert!(
        relocs.contains(&"R_PPC_COPY lib_data".to_string()),
        "{relocs:?}"
    );
    if t.mold_dir().is_some() {
        t.ok(
            "mold",
            &["-fPIC", "-shared", "-O2", "lib.c", "-o", "libmold.so"],
        );
        t.cc(&["-fPIC", "-shared", "-O2", "lib.c", "-o", "libl.so"]);
        // mold gives crti's guarded `__gmon_start__` call no PLT entry.
        let ours: Vec<String> = relocations(&t, "libl.so")
            .into_iter()
            .filter(|r| r != "R_PPC_JMP_SLOT __gmon_start__")
            .collect();
        assert_eq!(ours, relocations(&t, "libmold.so"));
    }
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
        for pic in ["-fpic", "-fPIC"] {
            let pic = if model == "local-exec" { "-fPIE" } else { pic };
            let object = format!("{model}{pic}.o");
            let flag = format!("-ftls-model={model}");
            t.cc(&["-O2", pic, &flag, "-c", "tls.c", "-o", &object]);
            // mold relaxes no ppc32 TLS access, and neither does bald: a
            // static link calls libc.a's `__tls_get_addr`.
            for mode in ["-static", "-no-pie", "-pie"] {
                let exe = format!("{model}{pic}{mode}");
                t.cc(&[mode, &object, "main.o", "def.o", "-o", &exe, "-lpthread"]);
                t.expect(&exe, "1048 1048\n");
            }
            if model == "local-exec" {
                continue;
            }
            // Kept in a library: DTPMOD/DTPREL and TPREL for the loader.
            let lib = format!("lib{}{pic}.so", model.replace('-', ""));
            t.cc(&["-shared", &object, "-o", &lib]);
            let exe = format!("{model}{pic}-dso");
            t.cc(&["main.o", &lib, "-L.", "-ldef", "-o", &exe, "-lpthread"]);
            // `ext` forced local-dynamic names this library's block.
            let want = if model == "local-dynamic" {
                "48 48\n"
            } else {
                "1048 1048\n"
            };
            t.expect(&exe, want);
        }
    }
    let relocs = relocations(&t, "libglobaldynamic-fPIC.so");
    assert!(
        relocs.iter().any(|r| r == "R_PPC_DTPMOD32 ext"),
        "{relocs:?}"
    );
    assert!(
        relocs.iter().any(|r| r == "R_PPC_DTPREL32 ext"),
        "{relocs:?}"
    );
    let relocs = relocations(&t, "libinitialexec-fpic.so");
    assert!(
        relocs.iter().any(|r| r == "R_PPC_TPREL32 ext"),
        "{relocs:?}"
    );
    assert!(
        t.readelf(&["-d"], "libinitialexec-fpic.so")
            .contains("STATIC_TLS")
    );
}

const THROWER: &str = r#"
#include <pthread.h>
#include <stdio.h>
void thrower(int x) { if (x) { printf("exiting %d\n", x); fflush(stdout); pthread_exit((void *)(long)x); } }
"#;

const CATCHER: &str = r#"
#include <stdio.h>
#include <pthread.h>
void thrower(int);
static int cleaned;
static void cleanup(int *p) { cleaned = *p; }
int foo1(int x) { return x * 7 + 3; }
int foo2(int x) { return x * 7 + 3; }
static void *body(void *arg) {
    int __attribute__((cleanup(cleanup))) v = foo1(2) + foo2(3);
    thrower(v);
    return 0;
}
int main(void) {
    pthread_t t; void *r;
    pthread_create(&t, 0, body, 0); pthread_join(t, &r);
    printf("cleaned %d ret %ld\n", cleaned, (long)r);
    return 0;
}
"#;

const UNWOUND: &str = "exiting 41\ncleaned 41 ret 41\n";

#[test]
fn forced_unwinding_crosses_a_library_and_survives_gc_icf_and_relocatable_links() {
    let (_, qemu) = require_tools!();
    let t = T::new(qemu);
    t.write("thrower.c", THROWER);
    t.write("catcher.c", CATCHER);
    let eh = "-fexceptions";
    t.cc(&[
        "-fPIC",
        "-shared",
        "-O2",
        eh,
        "thrower.c",
        "-o",
        "libthrower.so",
    ]);
    // Non-PIC code names its personality routine by absolute address in
    // the CIE: the import needs a canonical PLT entry.
    t.cc(&[
        "-O2",
        eh,
        "catcher.c",
        "-L.",
        "-lthrower",
        "-o",
        "dso",
        "-lpthread",
    ]);
    t.expect("dso", UNWOUND);
    t.cc(&[
        "-O2",
        "-g",
        eh,
        "-ffunction-sections",
        "-c",
        "thrower.c",
        "catcher.c",
    ]);
    t.cc(&[
        "-static",
        "thrower.o",
        "catcher.o",
        "-o",
        "static",
        "-lpthread",
    ]);
    t.expect("static", UNWOUND);
    t.cc(&[
        "thrower.o",
        "catcher.o",
        "-Wl,--gc-sections,--icf=all,--build-id,--emit-relocs,--compress-debug-sections=zlib",
        "-o",
        "gc",
        "-lpthread",
    ]);
    t.expect("gc", UNWOUND);
    assert!(t.readelf(&["-n"], "gc").contains("Build ID"));
    assert!(t.readelf(&["-r"], "gc").contains("R_PPC_REL24"));
    // A big-endian relocatable object that both linkers take back.
    t.cc(&["-r", "thrower.o", "catcher.o", "-o", "partial.o"]);
    assert!(t.readelf(&["-h"], "partial.o").contains("big endian"));
    t.cc(&["partial.o", "-o", "relinked", "-lpthread"]);
    t.expect("relinked", UNWOUND);
    t.gnu(&["partial.o", "-o", "gnu-relinked", "-lpthread"]);
    t.expect("gnu-relinked", UNWOUND);
}

const CALLS_LIB: &str = r#"
#include <stdio.h>
extern int ext_data;
int ext_fn(int x) { return x + 1; }
__attribute__((weak)) void maybe(void);
int lib(int x) { if (maybe) maybe(); printf("lib %d\n", ext_fn(x) + ext_data); return 0; }
"#;

const CALLS_MAIN: &str = r#"
int ext_data = 100;
int lib(int);
static int one(void) { return 1; }
static void *pick(void) { return (void *)one; }
int ifn(void) __attribute__((ifunc("pick")));
__attribute__((weak)) void maybe2(void);
int main(void) { if (maybe2) maybe2(); int (*volatile p)(void) = ifn; return lib(ifn() + p()); }
"#;

#[test]
fn inline_plt_calls_ifuncs_and_weak_calls_bind() {
    let (_, qemu) = require_tools!();
    let t = T::new(qemu);
    t.write("lib.c", CALLS_LIB);
    t.write("main.c", CALLS_MAIN);
    // `-mlongcall` and `-fno-plt` load the callee from its GOT slot
    // relative to r30 (`.got2` + 0x8000 under -fPIC, the GOT under -fpic)
    // or absolutely (`lis`) in fixed-position code.
    for (lib, flags) in [
        ("libpiclong.so", &["-fpic", "-mlongcall"][..]),
        ("libPIClong.so", &["-fPIC", "-mlongcall"]),
        ("libnoplt.so", &["-fPIC", "-fno-plt"]),
    ] {
        let mut args = flags.to_vec();
        args.extend(["-O2", "-shared", "lib.c", "-o", lib]);
        t.cc(&args);
        for (exe, mode) in [
            ("long-nopie", &["-fno-pic", "-mlongcall", "-no-pie"][..]),
            ("long-pie", &["-fPIE", "-mlongcall", "-pie"]),
            ("pie", &["-fPIE", "-pie"]),
        ] {
            let mut args = mode.to_vec();
            args.extend(["-O2", "main.c", lib, "-o", exe]);
            t.cc(&args);
            t.expect(exe, "lib 103\n");
        }
    }
    // Statically: IFUNCs through `.iplt` stubs and `.rela.iplt`.
    t.cc(&["-O2", "-fno-pic", "-mlongcall", "-c", "main.c"]);
    t.cc(&["-O2", "-fPIC", "-mlongcall", "-c", "lib.c"]);
    t.cc(&["-static", "main.o", "lib.o", "-o", "static"]);
    t.expect("static", "lib 103\n");
    assert!(t.readelf(&["-r"], "static").contains("R_PPC_IRELATIVE"));
}

#[test]
fn far_calls_go_through_thunks() {
    let (_, qemu) = require_tools!();
    let t = T::new(qemu);
    t.write(
        "main.c",
        "#include <stdio.h>\nint far_func(int);\nint near_back(int x) { return x * 2; }\n\
         int main(void) { printf(\"far %d\\n\", far_func(20)); return 0; }\n",
    );
    t.write(
        "far.c",
        "#include <stdio.h>\nint near_back(int);\n\
         int far_func(int x) { printf(\"in far\\n\"); return near_back(x) + 2; }\n",
    );
    // 40 MiB of code between the callers and their callees: a `bl` reaches
    // 32 MiB, so every call across it needs a thunk, including those to
    // PLT entries.
    t.write(
        "pad.s",
        ".section .text.pad,\"ax\",@progbits\n.space 40*1024*1024\n",
    );
    let want = "in far\nfar 42\n";
    t.cc(&["-O2", "-fno-pic", "-c", "main.c", "far.c", "pad.s"]);
    for mode in ["-no-pie", "-static"] {
        let exe = format!("far{mode}");
        t.cc(&[mode, "main.o", "pad.o", "far.o", "-o", &exe]);
        t.expect(&exe, want);
    }
    t.cc(&["-O2", "-fPIC", "-c", "main.c", "far.c"]);
    t.cc(&["-pie", "main.o", "pad.o", "far.o", "-o", "far-pie"]);
    t.expect("far-pie", want);
    // In a library, `near_back` may be interposed: its thunk leads to the
    // PLT entry.
    t.cc(&["-shared", "main.o", "pad.o", "far.o", "-o", "libfar.so"]);
    t.write(
        "use.c",
        "#include <stdio.h>\nint far_func(int);\n\
         int main(void) { printf(\"far %d\\n\", far_func(20)); return 0; }\n",
    );
    t.cc(&["-O2", "use.c", "-L.", "-lfar", "-o", "use"]);
    t.expect("use", want);
}

#[test]
fn object_attributes_merge_and_unsupported_forms_are_refused_by_name() {
    let (_, qemu) = require_tools!();
    let t = T::new(qemu);
    t.write(
        "f.c",
        "double half(double x) { return x / 2; }\nint main(void) { return half(2.0) != 1.0; }\n",
    );
    t.cc(&["-O2", "-c", "f.c"]);
    t.cc(&["-static", "f.o", "-o", "static"]);
    // One merged "gnu" subsection, where concatenation would leave dozens.
    let attributes = t.readelf(&["-A"], "static");
    assert_eq!(attributes.matches("Attribute Section: gnu").count(), 1);
    assert!(attributes.contains("hard float"), "{attributes}");
    // Hard-float and soft-float code pass doubles in different registers.
    t.cc(&["-O2", "-msoft-float", "-c", "f.c", "-o", "soft.o"]);
    t.write("g.c", "double g(double x) { return x; }\n");
    t.cc(&["-O2", "-c", "g.c"]);
    let error = t.fails(&["soft.o", "g.o", "-o", "mixed"]);
    assert!(error.contains("floating-point ABI"), "{error}");
    // `-mbss-plt` PIC code calls a `blrl` at `_GLOBAL_OFFSET_TABLE_ - 4`.
    t.write("v.c", "extern int v;\nint get(void) { return v; }\n");
    t.cc(&["-O2", "-fpic", "-mbss-plt", "-c", "v.c", "-o", "bss.o"]);
    let error = t.fails(&["-shared", "bss.o", "-o", "libbss.so"]);
    assert!(error.contains("-mbss-plt"), "{error}");
    let error = t.fails(&["-Wl,--bss-plt", "f.o", "-o", "bss"]);
    assert!(error.contains("--bss-plt is not implemented"), "{error}");
    // Small data (`-msdata`): mold refuses SDAREL16 too.
    t.write(
        "s.c",
        "int small = 1;\nint main(void) { return small - 1; }\n",
    );
    t.cc(&["-O2", "-msdata=sysv", "-c", "s.c"]);
    let error = t.fails(&["s.o", "-o", "sdata"]);
    assert!(error.contains("R_PPC_SDAREL16"), "{error}");
}
