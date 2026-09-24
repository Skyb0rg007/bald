//! SuperH SH-4 (little-endian, sh4-linux-gnu) tests.
//!
//! Where the host has `sh4-linux-gnu-gcc` and `qemu-sh4`, these link real
//! glibc C programs with bald (as the compiler driver's `ld`) and run them:
//! static, dynamic, PIE, shared libraries with copy relocations and lazy
//! binding, every TLS model, and forced unwinding (`pthread_exit`) through a
//! shared library's and the executable's cleanup frames. The same objects
//! are linked with GNU ld where a structural comparison says more than the
//! program's output. Every test skips cleanly when the toolchain or the
//! emulator is missing. (Debian ships no SH `g++`, so C++ is not linked here;
//! the unwinding test runs the same `.eh_frame`/LSDA/personality machinery.)

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::cross::gnu_and_qemu;
use bald_test_support_base::fs::make_file_link;

const SYSROOT: &str = "/usr/sh4-linux-gnu";

fn tools() -> Option<(&'static str, &'static str)> {
    gnu_and_qemu("sh4-linux-gnu-gcc", &["qemu-sh4-static", "qemu-sh4"])
        .filter(|_| Path::new(SYSROOT).join("lib/libc.a").exists())
}

macro_rules! require_tools {
    () => {
        match tools() {
            Some(tools) => tools,
            None => {
                eprintln!("skipping: no sh4-linux-gnu toolchain, sysroot or qemu-sh4");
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
    fn write(&self, name: &str, text: &str) -> PathBuf {
        let path = self.path(name);
        std::fs::write(&path, text).unwrap();
        path
    }
    /// Run the cross compiler driver; `bald` selects bald as its linker.
    fn driver(&self, bald: bool, args: &[&str]) -> Output {
        let mut cmd = Command::new("sh4-linux-gnu-gcc");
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
    fn bald(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .current_dir(self.dir.path())
            .args(args)
            .output()
            .expect("run bald")
    }
    fn run_in(&self, exe: &str, libs: &str) -> (String, Option<i32>) {
        let out = Command::new(self.qemu)
            .env("QEMU_LD_PREFIX", SYSROOT)
            .env(
                "QEMU_SET_ENV",
                format!("LD_LIBRARY_PATH={}", self.path(libs).display()),
            )
            .arg(self.path(exe))
            .output()
            .expect("run under qemu");
        (
            String::from_utf8_lossy(&out.stdout).into_owned()
                + &String::from_utf8_lossy(&out.stderr),
            out.status.code(),
        )
    }
    fn expect_in(&self, exe: &str, libs: &str, want: &str) {
        let (out, code) = self.run_in(exe, libs);
        assert_eq!(out, want, "{exe} printed the wrong thing");
        assert_eq!(code, Some(0), "{exe} exited {code:?}");
    }
    fn expect(&self, exe: &str, want: &str) {
        self.expect_in(exe, ".", want);
    }
}

fn readelf(args: &[&str], path: &Path) -> String {
    let out = Command::new("sh4-linux-gnu-readelf")
        .args(args)
        .arg("-W")
        .arg(path)
        .output()
        .expect("readelf");
    String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr)
}

/// Dynamic relocation types and the symbols they name, sorted: the part of
/// two linkers' outputs that has to agree.
fn dynamic_relocations(path: &Path) -> Vec<String> {
    let mut out: Vec<String> = readelf(&["-r"], path)
        .lines()
        .filter(|line| line.contains("R_SH_"))
        .map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            format!("{} {}", fields[2], fields.get(4).unwrap_or(&""))
        })
        .collect();
    out.sort();
    out
}

fn flags_line(path: &Path) -> String {
    readelf(&["-h"], path)
        .lines()
        .find(|line| line.contains("Flags:"))
        .unwrap_or_default()
        .to_string()
}

const HELLO: &str = r#"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static int cmp(const void *a, const void *b) { return *(const int *)a - *(const int *)b; }
int g = 3;
int *gp = &g;
int main(void) {
  int v[] = {5, 1, 4, 2, 3};
  qsort(v, 5, sizeof v[0], cmp);
  char *s = strdup("sh4");
  printf("%s ok %d%d%d%d%d %d\n", s, v[0], v[1], v[2], v[3], v[4], *gp);
  free(s);
  return 0;
}
"#;

const LIB: &str = r#"
#include <pthread.h>
#include <string.h>
__thread int lib_tls = 40;
static __thread int lib_local_tls = 7;
__thread char lib_tls_buf[16] = "tls";
int lib_data = 1234;
int lib_counter;
const char *lib_name = "libsh";
int (*lib_cb)(int);
int lib_add(int a, int b) { return a + b + lib_data; }
int lib_calls_back(int x) { return lib_cb ? lib_cb(x) : -1; }
int lib_tls_sum(void) {
  lib_local_tls++;
  return lib_tls + lib_local_tls + (int)strlen(lib_tls_buf);
}
int *lib_tls_addr(void) { return &lib_tls; }
static void unlock(int *p) { lib_counter += *p; }
void lib_exit_through(int v) {
  int token __attribute__((cleanup(unlock))) = v;
  pthread_exit((void *)(long)(v + 1));
}
"#;

const MAIN: &str = r#"
#include <pthread.h>
#include <stdio.h>
#include <string.h>
extern __thread int lib_tls __attribute__((tls_model("initial-exec")));
extern __thread char lib_tls_buf[16];
extern int lib_data, lib_counter;
extern const char *lib_name;
extern int (*lib_cb)(int);
int lib_add(int, int);
int lib_calls_back(int);
int lib_tls_sum(void);
int *lib_tls_addr(void);
void lib_exit_through(int);
extern int missing_weak(void) __attribute__((weak));
__thread int main_tls = 5;
static int twice(int x) { return 2 * x; }
int (*fp)(int, int) = lib_add;
int *dp = &lib_data;
static int cleaned;
static void mark(int *p) { cleaned += *p; }
static void *thread_fn(void *arg) {
  int token __attribute__((cleanup(mark))) = 100;
  main_tls += 1;
  lib_exit_through((int)(long)arg);
  return NULL;
}
int main(void) {
  int ok = 1;
  lib_cb = twice;
  ok &= lib_add(1, 2) == 1237;
  ok &= fp(3, 4) == 1241;
  ok &= *dp == 1234 && dp == &lib_data;
  ok &= lib_calls_back(21) == 42;
  ok &= strcmp(lib_name, "libsh") == 0;
  ok &= lib_tls == 40 && lib_tls_addr() == &lib_tls;
  ok &= lib_tls_sum() == 40 + 8 + 3;
  ok &= strcmp(lib_tls_buf, "tls") == 0;
  ok &= main_tls == 5;
  ok &= &missing_weak == 0;
  pthread_t t;
  void *ret;
  pthread_create(&t, NULL, thread_fn, (void *)7L);
  pthread_join(t, &ret);
  ok &= (long)ret == 8 && lib_counter == 7 && cleaned == 100;
  printf("%s %d %d %ld\n", ok ? "ok" : "FAIL", lib_counter, cleaned, (long)ret);
  return !ok;
}
"#;

const TLS: &str = r#"
#include <stdio.h>
__thread int a = 1;
__thread int b[4] = {2, 3, 4, 5};
static __thread int c = 6;
__thread int z;
int *addr_a(void) { return &a; }
int sum(void) { return a + b[3] + c + z; }
int main(void) {
  z = 10;
  c++;
  printf("tls %d %d\n", sum(), *addr_a());
  return 0;
}
"#;

#[test]
fn glibc_c_programs_run_static_dynamic_and_pie() {
    let (_, qemu) = require_tools!();
    let t = T::new(qemu);
    t.write("hello.c", HELLO);
    for (exe, flags) in [
        ("static", &["-static"][..]),
        ("dynamic", &["-no-pie"][..]),
        ("pie", &["-fPIE", "-pie"][..]),
        ("lazy", &["-Wl,-z,lazy"][..]),
        ("now", &["-fPIE", "-pie", "-Wl,-z,now"][..]),
    ] {
        let mut args = vec!["-O2", "-o", exe, "hello.c"];
        args.extend_from_slice(flags);
        t.cc(&args);
        t.expect(exe, "sh4 ok 12345 3\n");
    }
    let header = readelf(&["-h", "-l"], &t.path("pie"));
    assert!(header.contains("Renesas / SuperH SH"), "{header}");
    assert!(header.contains("ELF32"), "{header}");
    assert!(header.contains("DYN (Position-Independent"), "{header}");
    // GNU ld's shlelf_linux image base and 64 KiB segment alignment.
    let fixed = readelf(&["-l"], &t.path("dynamic"));
    assert!(
        fixed.contains("LOAD           0x000000 0x00400000 0x00400000")
            && fixed.contains("0x10000"),
        "{fixed}"
    );
    // e_flags merge as GNU ld does: static glibc's objects are a mix of
    // sh1, sh2, sh2e and the sh2a-or-sh* variants.
    t.gnu(&["-O2", "-static", "-o", "static-gnu", "hello.c"]);
    assert_eq!(
        flags_line(&t.path("static")),
        flags_line(&t.path("static-gnu"))
    );
}

#[test]
fn shared_libraries_copy_relocations_and_unwinding() {
    let (_, qemu) = require_tools!();
    let t = T::new(qemu);
    t.write("lib.c", LIB);
    t.write("main.c", MAIN);
    std::fs::create_dir_all(t.path("bald")).unwrap();
    std::fs::create_dir_all(t.path("gnu")).unwrap();
    t.cc(&[
        "-O2",
        "-fPIC",
        "-fexceptions",
        "-shared",
        "-pthread",
        "-o",
        "bald/libsh.so",
        "lib.c",
    ]);
    t.gnu(&[
        "-O2",
        "-fPIC",
        "-fexceptions",
        "-shared",
        "-pthread",
        "-o",
        "gnu/libsh.so",
        "lib.c",
    ]);
    // The same dynamic relocations, against the same symbols, as GNU ld.
    assert_eq!(
        dynamic_relocations(&t.path("bald/libsh.so")),
        dynamic_relocations(&t.path("gnu/libsh.so"))
    );
    let want = "ok 7 100 8\n";
    for (exe, flags) in [
        // Copy relocations and canonical PLT entries for fp/dp.
        ("nopie", &["-no-pie"][..]),
        ("lazy", &["-no-pie", "-Wl,-z,lazy"][..]),
        // An SH-4 PIE's PLT needs r12, so addresses are symbolic relocations.
        ("pie", &["-fPIE", "-pie"][..]),
        ("pie-lazy", &["-fPIE", "-pie", "-Wl,-z,lazy"][..]),
    ] {
        let mut args = vec!["-O2", "-fexceptions", "-pthread", "-o", exe, "main.c"];
        args.extend_from_slice(flags);
        args.extend_from_slice(&["-Lbald", "-lsh"]);
        t.cc(&args);
        t.expect_in(exe, "bald", want);
        // Either linker's library under bald's executable.
        t.expect_in(exe, "gnu", want);
    }
    // PLT entries are 20 bytes after a 16-byte PLT0, as mold and GNU ld lay
    // them out.
    let sections = readelf(&["-S"], &t.path("lazy"));
    let size = |name: &str| {
        sections
            .lines()
            .find(|line| line.contains(&format!(" {name} ")))
            .and_then(|line| line.split(']').nth(1))
            .and_then(|rest| rest.split_whitespace().nth(4))
            .map(|hex| u64::from_str_radix(hex, 16).unwrap())
            .unwrap_or_else(|| panic!("no {name}:\n{sections}"))
    };
    assert_eq!(size(".plt"), 16 + size(".rela.plt") / 12 * 20);
    let dynamic = readelf(&["-d"], &t.path("pie"));
    assert!(dynamic.contains("TEXTREL"), "Scrt1.o's pool: {dynamic}");
    let relocations = readelf(&["-r"], &t.path("pie"));
    assert!(
        relocations.contains("R_SH_DIR32") && relocations.contains("__libc_start_main"),
        "{relocations}"
    );
}

#[test]
fn every_tls_model_matches_gnu_ld() {
    let (_, qemu) = require_tools!();
    let t = T::new(qemu);
    t.write("tls.c", TLS);
    for model in [
        "global-dynamic",
        "local-dynamic",
        "initial-exec",
        "local-exec",
    ] {
        for (kind, flags) in [
            ("exe", &["-no-pie"][..]),
            ("pie", &["-fPIE", "-pie"][..]),
            ("pic", &["-fPIC"][..]),
            ("static", &["-static"][..]),
        ] {
            let exe = format!("{model}-{kind}");
            let model_flag = format!("-ftls-model={model}");
            let mut args = vec!["-O2", model_flag.as_str(), "-o", exe.as_str(), "tls.c"];
            args.extend_from_slice(flags);
            t.cc(&args);
            t.expect(&exe, "tls 23 1\n");
        }
    }
    // An executable keeps general-dynamic accesses (mold relaxes nothing on
    // SH-4; GNU ld rewrites the code), and the loader fills in the
    // executable's own module id: symbol-less DTPMOD32s and nothing else.
    let tls: Vec<String> = dynamic_relocations(&t.path("global-dynamic-pic"))
        .into_iter()
        .filter(|r| r.contains("TLS"))
        .collect();
    assert!(!tls.is_empty());
    assert!(tls.iter().all(|r| r == "R_SH_TLS_DTPMOD32 "), "{tls:?}");
}

#[test]
fn relocatable_output_keeps_addends_in_place() {
    let (_, qemu) = require_tools!();
    let t = T::new(qemu);
    t.write("lib.c", LIB);
    t.write("main.c", MAIN);
    t.gnu(&["-O2", "-fexceptions", "-c", "main.c", "-o", "main.o"]);
    t.gnu(&["-O2", "-fexceptions", "-c", "lib.c", "-o", "lib.o"]);
    let out = t.bald(&["-m", "shlelf_linux", "-r", "main.o", "lib.o", "-o", "r.o"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let gnu = Command::new("sh4-linux-gnu-ld")
        .current_dir(t.dir.path())
        .args(["-r", "main.o", "lib.o", "-o", "gnu.o"])
        .output()
        .unwrap();
    assert!(gnu.status.success());
    // GNU ld and mold read SH addends from the relocated word; the records
    // carry 0, and the words carry the rebased addends — byte for byte what
    // GNU ld writes.
    let relocations = readelf(&["-r"], &t.path("r.o"));
    assert!(relocations.contains(".rela.text"), "{relocations}");
    for line in relocations.lines().filter(|line| line.contains("R_SH_")) {
        assert!(line.split_whitespace().last() == Some("0"), "{line}");
    }
    let text = |path: &str| {
        let out = Command::new("sh4-linux-gnu-objcopy")
            .current_dir(t.dir.path())
            .args(["-O", "binary", "-j", ".text", path, "/dev/stdout"])
            .output()
            .unwrap();
        out.stdout
    };
    assert_eq!(text("r.o"), text("gnu.o"));
    t.cc(&["-pthread", "-o", "linked", "r.o"]);
    t.expect("linked", "ok 7 100 8\n");
}

#[test]
fn gc_sections_icf_and_emit_relocs() {
    let (_, qemu) = require_tools!();
    let t = T::new(qemu);
    t.write(
        "gc.c",
        r#"
#include <stdio.h>
__attribute__((noinline)) int used(int x) { return x * 3; }
__attribute__((noinline)) int unused(int x) { return x * 5; }
__attribute__((noinline)) int twin1(int x) { return x * 7 + 11; }
__attribute__((noinline)) int twin2(int x) { return x * 7 + 11; }
int (*volatile pick)(int) = twin2;
int main(void) { printf("%d %d\n", used(2), twin1(1) + pick(2)); return 0; }
"#,
    );
    t.cc(&[
        "-O2",
        "-ffunction-sections",
        "-static",
        "-o",
        "gc",
        "gc.c",
        "-Wl,--gc-sections,--icf=all,--emit-relocs",
    ]);
    t.expect("gc", "6 43\n");
    let symbols = readelf(&["-s"], &t.path("gc"));
    let addr = |name: &str| {
        symbols
            .lines()
            .find(|line| line.trim_end().ends_with(&format!(" {name}")))
            .map(|line| line.split_whitespace().nth(1).unwrap().to_string())
    };
    assert_eq!(addr("unused"), None, "--gc-sections kept it");
    assert_eq!(addr("twin1"), addr("twin2"), "--icf=all did not fold");
    // --emit-relocs records follow the object convention: addend 0.
    let relocations = readelf(&["-r"], &t.path("gc"));
    let text: Vec<&str> = relocations
        .lines()
        .skip_while(|line| !line.contains("'.rela.text'"))
        .filter(|line| line.contains("R_SH_"))
        .collect();
    assert!(!text.is_empty(), "{relocations}");
    assert!(
        text.iter()
            .all(|line| line.split_whitespace().last() == Some("0"))
    );
}

#[test]
fn unsupported_forms_are_refused_by_name() {
    let (_, qemu) = require_tools!();
    let t = T::new(qemu);
    let asm = |name: &str, text: &str| {
        t.write(&format!("{name}.s"), text);
        let out = Command::new("sh4-linux-gnu-as")
            .current_dir(t.dir.path())
            .args([&format!("{name}.s"), "-o", &format!("{name}.o")])
            .output()
            .unwrap();
        assert!(out.status.success());
    };
    // glibc's SH loader has no IRELATIVE; mold refuses ifunc here too.
    asm(
        "ifunc",
        "\t.text\n\t.globl f\n\t.type f,%gnu_indirect_function\nf:\n\trts\n\tnop\n\
         \t.globl _start\n_start:\n\tmov.l 1f,r0\n\trts\n\tnop\n\t.align 2\n1:\t.long f\n",
    );
    let out = t.bald(&["-m", "shlelf_linux", "ifunc.o", "-o", "ifunc"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success() && err.contains("ifunc"), "{err}");
    // A relaxation-era branch relocation outside mold's set.
    asm(
        "branch",
        "\t.text\n\t.globl _start\n_start:\n\t.reloc ., R_SH_IND12W, other\n\tbra 0f\n\tnop\n\
         0:\trts\n\tnop\n\t.globl other\nother:\n\trts\n\tnop\n",
    );
    let out = t.bald(&["-m", "shlelf_linux", "branch.o", "-o", "branch"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("R_SH_IND12W is not supported"), "{err}");
    // A big-endian emulation is not this target.
    let out = t.bald(&["-m", "shelf_linux", "-r", "branch.o", "-o", "big.o"]);
    assert!(!out.status.success());
    // SH's RELA dynamic relocations still read in-place addends in glibc.
    let out = t.bald(&["--no-apply-dynamic-relocs", "-r", "branch.o", "-o", "x.o"]);
    assert!(!out.status.success());
}
