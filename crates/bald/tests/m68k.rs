//! Motorola 68000 family (m68k-linux-gnu: big-endian ELFCLASS32, RELA) tests.
//!
//! Where the host has `m68k-linux-gnu-gcc` and `qemu-m68k`, these link real
//! glibc C programs with bald (as the compiler driver's `ld`) and run them:
//! static, dynamic, PIE, shared libraries with copy relocations, canonical
//! PLT entries and lazy binding, every TLS model with 32- and 16-bit GOT
//! offsets, interposition of a library's call to its own export, and forced
//! unwinding (`pthread_exit`) through a shared library's and the
//! executable's cleanup frames. The same objects are linked with GNU ld (and
//! mold, when its reference binary is present) where a structural
//! comparison says more than the program's output. Every test skips cleanly
//! when the toolchain or the emulator is missing. (Debian ships no m68k
//! `g++`, so C++ is not linked here; the unwinding tests run the same
//! `.eh_frame`/LSDA/personality machinery.)

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::cross::gnu_and_qemu;
use bald_test_support_base::fs::make_file_link;

const SYSROOT: &str = "/usr/m68k-linux-gnu";

fn tools() -> Option<(&'static str, &'static str)> {
    gnu_and_qemu("m68k-linux-gnu-gcc", &["qemu-m68k-static", "qemu-m68k"])
        .filter(|_| Path::new(SYSROOT).join("lib/libc.a").exists())
}

macro_rules! require_tools {
    () => {
        match tools() {
            Some(tools) => tools,
            None => {
                eprintln!("skipping: no m68k-linux-gnu toolchain, sysroot or qemu-m68k");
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
        let mut cmd = Command::new("m68k-linux-gnu-gcc");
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
    fn bald(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .current_dir(self.dir.path())
            .args(args)
            .output()
            .expect("run bald")
    }
    fn tool(&self, tool: &str, args: &[&str]) {
        let out = Command::new(tool)
            .current_dir(self.dir.path())
            .args(args)
            .output()
            .expect("run a binutils tool");
        assert!(
            out.status.success(),
            "{tool} {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    fn run_in(&self, exe: &str, libs: &str, preload: Option<&str>) -> (String, Option<i32>) {
        let mut env = format!("LD_LIBRARY_PATH={}", self.path(libs).display());
        if let Some(preload) = preload {
            env += &format!(",LD_PRELOAD={}", self.path(preload).display());
        }
        let out = Command::new(self.qemu)
            .env("QEMU_LD_PREFIX", SYSROOT)
            .env("QEMU_SET_ENV", env)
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
        let (out, code) = self.run_in(exe, libs, None);
        assert_eq!(out, want, "{exe} with {libs} printed the wrong thing");
        assert_eq!(code, Some(0), "{exe} exited {code:?}");
    }
    fn expect(&self, exe: &str, want: &str) {
        self.expect_in(exe, ".", want);
    }
}

fn readelf(args: &[&str], path: &Path) -> String {
    let out = Command::new("m68k-linux-gnu-readelf")
        .args(args)
        .arg("-W")
        .arg(path)
        .output()
        .expect("readelf");
    String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr)
}

/// Dynamic relocation types and the symbols they name, sorted: the part of
/// two linkers' outputs that has to agree. GNU ld also gives a PIC
/// library's personality routine, which only `DW.ref.*` data names, a PLT
/// entry nothing calls; mold and bald do not.
fn dynamic_relocations(path: &Path) -> Vec<String> {
    let mut out: Vec<String> = readelf(&["-r"], path)
        .lines()
        .filter(|line| line.contains("R_68K_"))
        .map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            format!("{} {}", fields[2], fields.get(4).unwrap_or(&""))
        })
        .filter(|r| !r.starts_with("R_68K_JMP_SLOT __gcc_personality_v0"))
        .collect();
    out.sort();
    out
}

/// A shared object's non-local dynamic symbols as sorted (type, binding,
/// name) triples.
fn dynamic_symbols(path: &Path) -> Vec<String> {
    let mut out: Vec<String> = readelf(&["--dyn-syms"], path)
        .lines()
        .filter_map(|line| {
            let w: Vec<&str> = line.split_whitespace().collect();
            (w.len() >= 8 && w[0].ends_with(':') && w[4] != "LOCAL")
                .then(|| format!("{} {} {}", w[3], w[4], w[7]))
        })
        .collect();
    out.sort();
    out
}

/// The program header types, in order, and PT_TLS's sizes and alignment.
fn segments(path: &Path) -> (Vec<String>, Option<String>) {
    let text = readelf(&["-l"], path);
    let rows: Vec<Vec<&str>> = text
        .lines()
        .map(|line| line.split_whitespace().collect::<Vec<_>>())
        .filter(|w| w.len() >= 7 && w[1].starts_with("0x"))
        .collect();
    let types = rows.iter().map(|w| w[0].to_string()).collect();
    let tls = rows
        .iter()
        .find(|w| w[0] == "TLS")
        .map(|w| format!("{} {} {}", w[4], w[5], w[w.len() - 1]));
    (types, tls)
}

fn section_size(path: &Path, name: &str) -> u64 {
    let sections = readelf(&["-S"], path);
    sections
        .lines()
        .find(|line| line.contains(&format!(" {name} ")))
        .and_then(|line| line.split(']').nth(1))
        .and_then(|rest| rest.split_whitespace().nth(4))
        .map(|hex| u64::from_str_radix(hex, 16).unwrap())
        .unwrap_or_else(|| panic!("no {name}:\n{sections}"))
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
  char *s = strdup("m68k");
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
const char *lib_name = "libm6";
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
  ok &= strcmp(lib_name, "libm6") == 0;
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
        t.expect(exe, "m68k ok 12345 3\n");
    }
    let header = readelf(&["-h", "-l"], &t.path("pie"));
    assert!(header.contains("MC68000"), "{header}");
    assert!(header.contains("ELF32"), "{header}");
    assert!(header.contains("big endian"), "{header}");
    assert!(header.contains("DYN (Position-Independent"), "{header}");
    // GNU ld's m68kelf image base and 8 KiB segment alignment.
    let fixed = readelf(&["-l"], &t.path("dynamic"));
    assert!(
        fixed.contains("LOAD           0x000000 0x80000000 0x80000000") && fixed.contains("0x2000"),
        "{fixed}"
    );
    // mold's PLT: an 18-byte PLT0 and 14-byte entries.
    let lazy = t.path("lazy");
    assert_eq!(
        section_size(&lazy, ".plt"),
        18 + section_size(&lazy, ".rela.plt") / 12 * 14
    );
    // The same header flags and segment kinds as GNU ld.
    t.gnu(&["-O2", "-static", "-o", "static-gnu", "hello.c"]);
    t.gnu(&["-O2", "-no-pie", "-o", "dynamic-gnu", "hello.c"]);
    let flags = |name: &str| {
        readelf(&["-h"], &t.path(name))
            .lines()
            .find(|line| line.contains("Flags:"))
            .unwrap_or_default()
            .to_string()
    };
    assert_eq!(flags("static"), flags("static-gnu"));
    let kinds = |name: &str| {
        let mut kinds = segments(&t.path(name)).0;
        kinds.sort();
        kinds.dedup();
        kinds
    };
    for kind in kinds("dynamic-gnu") {
        assert!(kinds("dynamic").contains(&kind), "no {kind} segment");
    }
    // Compressed debug sections carry an Elf32_Chdr in the target's order.
    t.cc(&[
        "-O2",
        "-g",
        "-o",
        "debug",
        "hello.c",
        "-Wl,--compress-debug-sections=zlib",
    ]);
    t.expect("debug", "m68k ok 12345 3\n");
    let info = readelf(&["--debug-dump=info"], &t.path("debug"));
    assert!(
        info.contains("hello.c") && !info.contains("Warning"),
        "{info}"
    );
}

#[test]
fn shared_libraries_match_gnu_ld_and_mold_and_unwind() {
    let (_, qemu) = require_tools!();
    let t = T::new(qemu);
    t.write("lib.c", LIB);
    t.write("main.c", MAIN);
    let mut linkers = vec!["bald", "gnu"];
    if t.mold_dir().is_some() {
        linkers.push("mold");
    }
    // -fPIC names GOT slots with 32-bit offsets, -fpic with 16-bit ones.
    for pic in ["-fPIC", "-fpic"] {
        for ld in &linkers {
            std::fs::create_dir_all(t.path(ld)).unwrap();
            let out = format!("{ld}/libm6.so");
            t.ok(
                ld,
                &[
                    "-O2",
                    pic,
                    "-fexceptions",
                    "-shared",
                    "-pthread",
                    "-o",
                    &out,
                    "lib.c",
                ],
            );
        }
        let bald_lib = t.path("bald/libm6.so");
        let gnu_lib = t.path("gnu/libm6.so");
        // The same dynamic relocations, against the same symbols, and the
        // same exports and imports as GNU ld.
        assert_eq!(
            dynamic_relocations(&bald_lib),
            dynamic_relocations(&gnu_lib)
        );
        assert_eq!(dynamic_symbols(&bald_lib), dynamic_symbols(&gnu_lib));
        assert_eq!(segments(&bald_lib).1, segments(&gnu_lib).1, "PT_TLS");
        let want = "ok 7 100 8\n";
        for (exe, flags) in [
            // Copy relocations and canonical PLT entries for fp/dp.
            ("nopie", &["-no-pie"][..]),
            ("lazy", &["-no-pie", "-Wl,-z,lazy"][..]),
            ("pie", &["-fPIE", "-pie"][..]),
            ("pie-lazy", &["-fPIE", "-pie", "-Wl,-z,lazy"][..]),
        ] {
            let mut args = vec!["-O2", "-fexceptions", "-pthread", "-o", exe, "main.c"];
            args.extend_from_slice(flags);
            args.extend_from_slice(&["-Lbald", "-lm6"]);
            t.cc(&args);
            // Every linker's library under bald's executable.
            for ld in &linkers {
                t.expect_in(exe, ld, want);
            }
            // And bald's library under GNU ld's executable.
            let gnu_exe = format!("gnu-{exe}");
            args[4] = &gnu_exe;
            t.gnu(&args);
            t.expect_in(&gnu_exe, "bald", want);
        }
    }
    let relocations = readelf(&["-r"], &t.path("nopie"));
    assert!(
        relocations.contains("R_68K_COPY") && relocations.contains("R_68K_JMP_SLOT"),
        "{relocations}"
    );
}

#[test]
fn a_library_call_to_its_own_export_can_be_interposed() {
    let (_, qemu) = require_tools!();
    let t = T::new(qemu);
    t.write(
        "lib.c",
        "int helper(int x) { return x + 1; }\nint compute(int x) { return helper(x) * 10; }\n",
    );
    t.write("pre.c", "int helper(int x) { return x + 5; }\n");
    t.write(
        "main.c",
        "#include <stdio.h>\nint compute(int);\n\
         int main(void) { printf(\"%d\\n\", compute(1)); return 0; }\n",
    );
    t.cc(&["-O2", "-fPIC", "-shared", "-o", "libc1.so", "lib.c"]);
    t.cc(&["-O2", "-fPIC", "-shared", "-o", "libpre.so", "pre.c"]);
    t.cc(&["-O2", "-o", "main", "main.c", "-L.", "-lc1"]);
    t.expect("main", "20\n");
    let (out, code) = t.run_in("main", ".", Some("libpre.so"));
    assert_eq!((out.as_str(), code), ("60\n", Some(0)));
    // -Bsymbolic binds the call inside the library.
    t.cc(&[
        "-O2",
        "-fPIC",
        "-shared",
        "-Wl,-Bsymbolic",
        "-o",
        "libc1.so",
        "lib.c",
    ]);
    let (out, code) = t.run_in("main", ".", Some("libpre.so"));
    assert_eq!((out.as_str(), code), ("20\n", Some(0)));
}

#[test]
fn every_tls_model_runs_everywhere() {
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
            ("small-pic", &["-fpic"][..]),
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
    // Nothing is relaxed on m68k: an executable keeps general-dynamic
    // accesses, and the loader fills in its own module id, which the
    // symbol-less DTPMOD32s ask for (the offsets are link-time constants,
    // biased by 0x8000).
    let tls: Vec<String> = dynamic_relocations(&t.path("global-dynamic-pic"))
        .into_iter()
        .filter(|r| r.contains("TLS"))
        .collect();
    assert!(!tls.is_empty());
    assert!(tls.iter().all(|r| r == "R_68K_TLS_DTPMOD32 "), "{tls:?}");
    // A static executable's TLS segment is GNU ld's.
    t.gnu(&[
        "-O2",
        "-ftls-model=global-dynamic",
        "-static",
        "-o",
        "gnu-static",
        "tls.c",
    ]);
    assert_eq!(
        segments(&t.path("global-dynamic-static")).1,
        segments(&t.path("gnu-static")).1
    );
}

/// Every narrow and GOT/PLT-relative relocation form, which GCC rarely or
/// never emits, checked at run time against its 32-bit twin (see the
/// fixture). mold refuses R_68K_PLT32O and checks R_68K_TLS_LE16 as
/// unsigned; GNU ld asserts on the object, so there is nothing to compare.
#[test]
fn every_relocation_form_agrees_with_its_32_bit_twin() {
    let (_, qemu) = require_tools!();
    let t = T::new(qemu);
    t.write("forms.s", include_str!("fixtures/m68k_forms.s"));
    t.tool("m68k-linux-gnu-as", &["forms.s", "-o", "forms.o"]);
    let out = t.bald(&["-m", "m68kelf", "-static", "forms.o", "-o", "forms"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let (output, code) = t.run_in("forms", ".", None);
    assert_eq!(code, Some(0), "check {code:?} failed: {output}");
}

#[test]
fn relocatable_output_gc_icf_and_emit_relocs() {
    let (_, qemu) = require_tools!();
    let t = T::new(qemu);
    t.write("lib.c", LIB);
    t.write("main.c", MAIN);
    t.gnu(&["-O2", "-fexceptions", "-c", "main.c", "-o", "main.o"]);
    t.gnu(&["-O2", "-fexceptions", "-c", "lib.c", "-o", "lib.o"]);
    let out = t.bald(&["-m", "m68kelf", "-r", "main.o", "lib.o", "-o", "r.o"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    t.tool(
        "m68k-linux-gnu-ld",
        &["-r", "main.o", "lib.o", "-o", "gnu.o"],
    );
    // Big-endian RELA records, and section bytes identical to GNU ld's.
    let relocations = readelf(&["-r"], &t.path("r.o"));
    assert!(
        relocations.contains("R_68K_TLS_LE32") && relocations.contains("lib_exit_through"),
        "{relocations}"
    );
    let text = |path: &str| {
        let out = Command::new("m68k-linux-gnu-objcopy")
            .current_dir(t.dir.path())
            .args(["-O", "binary", "-j", ".text", path, "/dev/stdout"])
            .output()
            .unwrap();
        out.stdout
    };
    assert_eq!(text("r.o"), text("gnu.o"));
    t.cc(&["-pthread", "-o", "linked", "r.o"]);
    t.expect("linked", "ok 7 100 8\n");
    t.cc(&["-static", "-pthread", "-o", "linked-static", "r.o"]);
    t.expect("linked-static", "ok 7 100 8\n");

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
    for (exe, flags) in [
        ("gc-static", &["-static"][..]),
        ("gc-pie", &["-fPIE", "-pie"][..]),
    ] {
        let mut args = vec![
            "-O2",
            "-g",
            "-ffunction-sections",
            "-o",
            exe,
            "gc.c",
            "-Wl,--gc-sections,--icf=all,--emit-relocs",
        ];
        args.extend_from_slice(flags);
        t.cc(&args);
        t.expect(exe, "6 43\n");
        let symbols = readelf(&["-s"], &t.path(exe));
        let addr = |name: &str| {
            symbols
                .lines()
                .find(|line| line.trim_end().ends_with(&format!(" {name}")))
                .map(|line| line.split_whitespace().nth(1).unwrap().to_string())
        };
        assert_eq!(addr("unused"), None, "--gc-sections kept it");
        assert_eq!(addr("twin1"), addr("twin2"), "--icf=all did not fold");
        let relocations = readelf(&["-r"], &t.path(exe));
        assert!(
            relocations.contains("'.rela.text'") && relocations.contains("R_68K_PLT32"),
            "{relocations}"
        );
    }
}

#[test]
fn unsupported_forms_are_refused_by_name() {
    let (_, qemu) = require_tools!();
    let t = T::new(qemu);
    // The m68k psABI has no IRELATIVE; mold refuses ifunc too.
    t.write(
        "ifunc.s",
        "\t.text\n\t.globl f\n\t.type f,%gnu_indirect_function\nf:\trts\n\
         \t.globl _start\n_start:\tjsr f\n",
    );
    t.tool("m68k-linux-gnu-as", &["ifunc.s", "-o", "ifunc.o"]);
    let out = t.bald(&["-m", "m68kelf", "ifunc.o", "-o", "ifunc"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && err.contains("not supported on m68k"),
        "{err}"
    );
    // Local-exec in a shared library, and a byte order that is not this
    // target's.
    t.write("tls.c", TLS);
    let out = t.driver(
        "bald",
        &[
            "-O2",
            "-ftls-model=local-exec",
            "-fPIC",
            "-shared",
            "-o",
            "le.so",
            "tls.c",
        ],
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("R_68K_TLS_LE32"), "{err}");
    let out = t.bald(&["-EL", "-m", "m68kelf", "ifunc.o", "-o", "x"]);
    assert!(!out.status.success());
    let out = t.driver("bald", &["-o", "x", "tls.c", "-Wl,--gdb-index"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("--gdb-index"), "{err}");
}
