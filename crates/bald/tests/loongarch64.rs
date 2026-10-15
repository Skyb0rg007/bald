//! LoongArch (LA64, LP64D) ELF backend tests.
//!
//! Everything here is checked by running it: real glibc programs are linked
//! by bald through `loongarch64-linux-gnu-gcc-14 -B<dir with ld -> bald>` and
//! executed under `qemu-loongarch64-static` — static, dynamic, PIE and static
//! PIE images, a shared library used from each, every TLS model and both TLS
//! dialects, IFUNCs, the medium and extreme code models, unwinding across a
//! DSO, and C++ exceptions when clang can compile for the target. The rest
//! compares against GNU ld and mold on the same objects: dynamic relocations,
//! relaxation (the relaxed image must be as small as mold's), and the
//! refusals. Every test skips cleanly when the cross toolchain or qemu is
//! missing.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::cross::mold;
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_base::elf_libc::bald_as_ld;
use bald_test_support_base::elf_tools::{available, objdump_mnemonics};
use bald_test_support_base::fs::make_file_link;
use bald_test_support_dynamic::preemption::{Reference, Target, check_preemptible_references};

const GCC: &str = "loongarch64-linux-gnu-gcc-14";
const QEMU: &str = "qemu-loongarch64-static";
const SYSROOT: &str = "/usr/loongarch64-linux-gnu";
const OBJDUMP: &str = "loongarch64-linux-gnu-objdump";
const READELF: &str = "loongarch64-linux-gnu-readelf";

fn tools() -> bool {
    static OK: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *OK.get_or_init(|| {
        let ok = available(GCC) && available(QEMU) && available(READELF);
        if !ok {
            eprintln!("skipping: no {GCC}, {QEMU} or {READELF}");
        }
        ok
    })
}

struct La {
    t: TestDir,
    bald: PathBuf,
}

impl La {
    fn new() -> Self {
        let t = TestDir::new();
        let bald = bald_as_ld(&t);
        La { t, bald }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.t.path(name)
    }

    fn write(&self, name: &str, text: &str) -> PathBuf {
        let p = self.path(name);
        std::fs::write(&p, text).unwrap();
        p
    }

    /// Compile `src` to the object `out` without linking.
    fn object(&self, src: &Path, out: &Path, flags: &[&str]) {
        let output = Command::new(GCC)
            .args(flags)
            .arg("-c")
            .arg(src)
            .arg("-o")
            .arg(out)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    /// Run the cross gcc driver; `ld` selects the linker ("bald", "gnu",
    /// "mold"). Returns the output path on success, panicking otherwise.
    fn gcc(&self, ld: &str, out: &str, args: &[&str], inputs: &[&Path]) -> PathBuf {
        let o = self.path(out);
        let output = self.gcc_output(ld, &o, args, inputs);
        assert!(
            output.status.success(),
            "{GCC} ({ld}) {args:?} failed:\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        o
    }

    fn gcc_output(&self, ld: &str, o: &Path, args: &[&str], inputs: &[&Path]) -> Output {
        let mut cmd = Command::new(GCC);
        match ld {
            "bald" => {
                cmd.arg(format!("-B{}", self.bald.display()));
            }
            "mold" => {
                cmd.arg(format!("-B{}", mold_dir(&self.t).unwrap().display()));
            }
            _ => {}
        }
        cmd.args(args)
            .args(inputs)
            .arg(format!("-L{}", self.t.dir.path().display()))
            .arg("-o")
            .arg(o)
            .output()
            .unwrap()
    }

    fn run(&self, exe: &Path) -> Output {
        Command::new(QEMU)
            .args(["-L", SYSROOT])
            .env("QEMU_LD_PREFIX", SYSROOT)
            .env("LD_LIBRARY_PATH", self.t.dir.path())
            .arg(exe)
            .output()
            .unwrap()
    }

    /// Run and require exit status 0 and `expect` in stdout.
    fn check(&self, exe: &Path, expect: &str) {
        let r = self.run(exe);
        let stdout = String::from_utf8_lossy(&r.stdout);
        assert!(
            r.status.success() && stdout.contains(expect),
            "{} did not run cleanly: {:?}\nstdout: {stdout}\nstderr: {}",
            exe.display(),
            r.status,
            String::from_utf8_lossy(&r.stderr)
        );
    }
}

/// A directory whose `ld` is mold, when the reference mold binary exists.
fn mold_dir(t: &TestDir) -> Option<PathBuf> {
    let mold = mold()?;
    let dir = t.path("molddir");
    std::fs::create_dir_all(&dir).unwrap();
    let ld = dir.join("ld");
    if !ld.exists() {
        make_file_link(&mold, &ld).unwrap();
    }
    Some(dir)
}

fn readelf(args: &[&str], file: &Path) -> String {
    let out = Command::new(READELF).args(args).arg(file).output().unwrap();
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// A shared object's exported and imported dynamic symbols as sorted
/// (type, binding, name) triples; GNU ld's extra section symbols are local.
fn dynamic_symbols(file: &Path) -> Vec<String> {
    let mut v: Vec<String> = readelf(&["--dyn-syms", "-W"], file)
        .lines()
        .filter_map(|line| {
            let w: Vec<&str> = line.split_whitespace().collect();
            (w.len() >= 8 && w[0].ends_with(':') && w[4] != "LOCAL")
                .then(|| format!("{} {} {}", w[3], w[4], w[7]))
        })
        .collect();
    v.sort();
    v
}

/// The program header types, in order.
fn segment_types(file: &Path) -> Vec<String> {
    readelf(&["-lW"], file)
        .lines()
        .skip_while(|l| !l.trim_start().starts_with("Type"))
        .skip(1)
        .take_while(|l| !l.trim().is_empty())
        .filter_map(|l| l.split_whitespace().next().map(str::to_string))
        .collect()
}

fn mnemonics(p: &Path, function: &str) -> Vec<String> {
    objdump_mnemonics(OBJDUMP, p, function)
}

/// A shared object's dynamic relocations as sorted (type, symbol) pairs —
/// what the loader will do, without the addresses that legitimately differ
/// between linkers.
fn dynamic_relocations(file: &Path) -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = readelf(&["-rW"], file)
        .lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            let (_off, _info, ty) = (words.next()?, words.next()?, words.next()?);
            if !ty.starts_with("R_LARCH_") {
                return None;
            }
            let sym = words.nth(1).unwrap_or("").to_string();
            let sym = if ty == "R_LARCH_RELATIVE" || ty == "R_LARCH_IRELATIVE" {
                String::new()
            } else {
                sym
            };
            Some((ty.to_string(), sym))
        })
        .collect();
    v.sort();
    v
}

const LIB_C: &str = r#"
#include <stdio.h>
int lib_data = 100;
int lib_array[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10};
__thread int lib_tls = 7;
__thread int lib_tls2[4] = {1, 2, 3, 4};
static __thread int lib_static_tls = 3;
extern int exe_value(void) __attribute__((weak));
int lib_func(int x) { return x + lib_data + lib_array[3]; }
int (*lib_fp)(int) = lib_func;
const char *lib_str = "lib-string";
int lib_tls_sum(void) { lib_static_tls += 1; return lib_tls + lib_tls2[2] + lib_static_tls; }
int *lib_tls_addr(void) { return &lib_tls; }
int lib_calls_exe(void) { return exe_value ? exe_value() : -1; }
static int ctor_ran;
__attribute__((constructor)) static void lib_ctor(void) { ctor_ran = 42; }
int lib_ctor_ran(void) { return ctor_ran; }
"#;

const MAIN_C: &str = r#"
#include <stdio.h>
#include <string.h>
extern int lib_data;
extern int lib_array[16];
extern __thread int lib_tls;
extern int lib_func(int);
extern int (*lib_fp)(int);
extern const char *lib_str;
extern int lib_tls_sum(void);
extern int *lib_tls_addr(void);
extern int lib_calls_exe(void);
extern int lib_ctor_ran(void);
__thread int exe_tls = 11;
static __thread long exe_tls_big[300];
int exe_value(void) { return 1234; }
static int impl_b(int x) { return x * 3; }
static int (*resolve_mul(void))(int) { int (*p)(int) = impl_b; __asm__("" : "+r"(p)); return p; }
int mul(int) __attribute__((ifunc("resolve_mul")));
int main(void) {
  int fails = 0;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
  CHECK(lib_func(1) == 105);
  CHECK(lib_fp(2) == 106);
  CHECK(strcmp(lib_str, "lib-string") == 0);
  CHECK(lib_data == 100);
  lib_data = 5;
  CHECK(lib_func(0) == 9);
  CHECK(lib_array[9] == 10);
  CHECK(lib_tls == 7);
  lib_tls = 8;
  CHECK(*lib_tls_addr() == 8);
  CHECK(lib_tls_sum() == 15);
  CHECK(exe_tls == 11);
  exe_tls_big[299] = 5;
  CHECK(exe_tls_big[299] + exe_tls == 16);
  CHECK(lib_calls_exe() == 1234);
  CHECK(lib_ctor_ran() == 42);
  CHECK(mul(7) == 21);
  int (*volatile mp)(int) = mul;
  CHECK(mp(2) == 6);
  printf("main fails=%d\n", fails);
  return fails;
}
"#;

const TLS_C: &str = r#"
#include <stdio.h>
#include <pthread.h>
__thread int gd_var __attribute__((tls_model("global-dynamic"))) = 1;
__thread int ld_var __attribute__((tls_model("local-dynamic"))) = 2;
static __thread int ld_static __attribute__((tls_model("local-dynamic"))) = 3;
__thread int ie_var __attribute__((tls_model("initial-exec"))) = 4;
__thread int le_var __attribute__((tls_model("local-exec"))) = 5;
__thread char big[70000] __attribute__((tls_model("local-exec")));
__thread int after_big __attribute__((tls_model("local-exec"))) = 6;
__thread int after_big_ie __attribute__((tls_model("initial-exec"))) = 7;
__thread int after_big_gd __attribute__((tls_model("global-dynamic"))) = 8;
static int sum(void) {
  return gd_var + ld_var + ld_static + ie_var + le_var + after_big + after_big_ie
       + after_big_gd + big[69999];
}
static void *thread(void *arg) {
  (void)arg;
  gd_var += 10;
  ld_static += 10;
  big[69999] = 1;
  return (void *)(long)sum();
}
int main(void) {
  int s = sum();
  void *r;
  pthread_t t;
  pthread_create(&t, 0, thread, 0);
  pthread_join(t, &r);
  printf("tls main=%d thread=%ld\n", s, (long)r);
  return !(s == 36 && (long)r == 57);
}
"#;

const HELLO_C: &str = r#"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static __thread int counter = 41;
int main(int argc, char **argv) {
  counter += argc;
  char *heap = malloc(4096);
  memset(heap, 'x', 4095);
  heap[4095] = 0;
  printf("ok counter=%d %zu %s\n", counter, strlen(heap), argv[0] ? "argv" : "none");
  free(heap);
  return 0;
}
"#;

/// Each image kind, from the same C, run under qemu.
#[test]
fn glibc_programs_run_in_every_image_kind() {
    if !tools() {
        return;
    }
    let la = La::new();
    let src = la.write("hello.c", HELLO_C);
    for (name, flags) in [
        ("static", &["-static", "-O2"][..]),
        ("dynamic", &["-no-pie", "-O2"]),
        ("pie", &["-pie", "-fPIE", "-O2"]),
        ("static-pie", &["-static-pie", "-fPIE", "-O2"]),
        ("no-relax", &["-O2", "-Wl,--no-relax"]),
        ("medium", &["-mcmodel=medium", "-O2", "-static"]),
        ("extreme", &["-mcmodel=extreme", "-O2", "-pie", "-fPIE"]),
    ] {
        let exe = la.gcc("bald", name, flags, &[&src]);
        la.check(&exe, "ok counter=42 4095 argv");
        assert!(
            readelf(&["-h"], &exe).contains("DOUBLE-FLOAT, OBJ-v1"),
            "{name}: e_flags not carried from the inputs"
        );
    }
}

/// A bald-linked shared library used by bald-linked executables of every
/// kind, and each half against the other linker's.
#[test]
fn shared_library_round_trips() {
    if !tools() {
        return;
    }
    let la = La::new();
    let lib = la.write("lib.c", LIB_C);
    let main = la.write("main.c", MAIN_C);
    la.gcc("bald", "liblib.so", &["-shared", "-fPIC", "-O2"], &[&lib]);
    for (name, flags) in [
        ("m_dyn", &["-O2", "-no-pie"][..]),
        ("m_pie", &["-O2", "-pie", "-fPIE"]),
        ("m_copy", &["-O2", "-no-pie", "-mdirect-extern-access"]),
    ] {
        let exe = la.gcc("bald", name, flags, &[&main, Path::new("-llib")]);
        la.check(&exe, "main fails=0");
    }
    let exe = la.gcc("bald", "m_static", &["-O2", "-static"], &[&main, &lib]);
    la.check(&exe, "main fails=0");
    // A GNU ld executable against bald's library.
    let exe = la.gcc("gnu", "m_gnu_exe", &["-O2"], &[&main, Path::new("-llib")]);
    la.check(&exe, "main fails=0");
    // And a bald executable against GNU ld's library.
    la.gcc("gnu", "liblib.so", &["-shared", "-fPIC", "-O2"], &[&lib]);
    let exe = la.gcc("bald", "m_gnu_lib", &["-O2"], &[&main, Path::new("-llib")]);
    la.check(&exe, "main fails=0");
}

/// Every TLS model, in both dialects, in every image kind; descriptors
/// relax to initial- or local-exec in an executable.
#[test]
fn thread_locals_in_every_model_and_dialect() {
    if !tools() {
        return;
    }
    let la = La::new();
    let src = la.write("tls.c", TLS_C);
    for (name, flags) in [
        ("trad", &["-O2", "-pthread"][..]),
        ("trad_pie", &["-O2", "-fPIC", "-pie", "-pthread"]),
        ("trad_static", &["-O2", "-static", "-pthread"]),
        ("desc", &["-O2", "-fPIC", "-mtls-dialect=desc", "-pthread"]),
        (
            "desc_pie",
            &["-O2", "-fPIC", "-pie", "-mtls-dialect=desc", "-pthread"],
        ),
        (
            "desc_static",
            &["-O2", "-fPIC", "-static", "-mtls-dialect=desc", "-pthread"],
        ),
        (
            "desc_norelax",
            &[
                "-O2",
                "-fPIC",
                "-mtls-dialect=desc",
                "-pthread",
                "-Wl,--no-relax",
            ],
        ),
        (
            "extreme",
            &["-O2", "-fPIC", "-pie", "-mcmodel=extreme", "-pthread"],
        ),
        ("medium", &["-O2", "-mcmodel=medium", "-static", "-pthread"]),
        // The extreme code model's descriptors, relaxed to IE and LE.
        (
            "extreme_desc",
            &[
                "-O2",
                "-fPIC",
                "-pie",
                "-mcmodel=extreme",
                "-mtls-dialect=desc",
                "-pthread",
            ],
        ),
        (
            "extreme_desc_static",
            &[
                "-O2",
                "-fPIC",
                "-static",
                "-mcmodel=extreme",
                "-mtls-dialect=desc",
                "-pthread",
            ],
        ),
        ("debug", &["-O2", "-g", "-pthread", "-Wl,--gc-sections"]),
    ] {
        let exe = la.gcc("bald", name, flags, &[&src]);
        la.check(&exe, "tls main=36 thread=57");
    }
}

/// The TLS descriptors a shared library keeps are the ones GNU ld keeps, and
/// its whole set of dynamic relocations, its dynamic symbols and its segment
/// kinds match.
#[test]
fn shared_library_dynamic_relocations_match_gnu_ld() {
    if !tools() {
        return;
    }
    let la = La::new();
    let lib = la.write("lib.c", LIB_C);
    for dialect in ["trad", "desc"] {
        let flags = [
            "-shared",
            "-fPIC",
            "-O2",
            &format!("-mtls-dialect={dialect}"),
        ];
        let flags: Vec<&str> = flags.iter().map(|s| &**s).collect();
        let ours = la.gcc("bald", &format!("ours_{dialect}.so"), &flags, &[&lib]);
        let gnu = la.gcc("gnu", &format!("gnu_{dialect}.so"), &flags, &[&lib]);
        assert_eq!(
            dynamic_relocations(&ours),
            dynamic_relocations(&gnu),
            "{dialect}: dynamic relocations differ from GNU ld's"
        );
        assert_eq!(dynamic_symbols(&ours), dynamic_symbols(&gnu), "{dialect}");
        // bald, like mold, also gives a library a PT_PHDR.
        let mut kinds = [segment_types(&ours), segment_types(&gnu)];
        for k in &mut kinds {
            k.retain(|t| t != "PHDR");
            k.sort();
            k.dedup();
        }
        assert_eq!(kinds[0], kinds[1], "{dialect}: segment kinds differ");
        // A kept descriptor's address shrinks to one `pcaddi` in both. (GNU
        // ld also shrinks the general-dynamic tls_index address, which mold
        // does not, so the traditional dialect differs by design.)
        if dialect == "desc" && available(OBJDUMP) {
            assert_eq!(
                mnemonics(&ours, "lib_tls_sum"),
                mnemonics(&gnu, "lib_tls_sum"),
                "{dialect}: lib_tls_sum is relaxed differently from GNU ld"
            );
        }
    }
}

/// The extreme code model's descriptor sequence in a shared library
/// (`pcalau12i`, `li.d`, `lu32i.d`, `lu52i.d`, `add.d`) addresses its
/// `R_LARCH_TLS_DESC64` slot across 12 GiB, as GNU ld's does. (The
/// emulator's glibc predates LoongArch descriptors, so nothing runs it.)
#[test]
fn extreme_model_descriptors_reach_their_slots() {
    if !tools() || !available(OBJDUMP) {
        return;
    }
    let la = La::new();
    let src = la.write("lib.c", LIB_C);
    let obj = la.path("lib.o");
    la.object(
        &src,
        &obj,
        &["-O2", "-fPIC", "-mcmodel=extreme", "-mtls-dialect=desc"],
    );
    let out = la.path("far.so");
    let link = Command::new(la.bald.join("ld"))
        .args(["-shared", "--section-start=.got=0x300000000", "-o"])
        .arg(&out)
        .arg(&obj)
        .output()
        .unwrap();
    assert!(
        link.status.success(),
        "{}",
        String::from_utf8_lossy(&link.stderr)
    );
    let mut slots: Vec<u64> = readelf(&["-rW"], &out)
        .lines()
        .filter(|line| line.contains("R_LARCH_TLS_DESC64"))
        .map(|line| u64::from_str_radix(line.split_whitespace().next().unwrap(), 16).unwrap())
        .collect();
    slots.sort();
    assert!(!slots.is_empty());
    // Decode every sequence: the page of the `pcalau12i` plus its high
    // part, plus the 64-bit offset the other four build.
    let dump = String::from_utf8(
        Command::new(OBJDUMP)
            .arg("-d")
            .arg(&out)
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    let words: Vec<(u64, u32)> = dump
        .lines()
        .filter_map(|line| {
            let mut fields = line.split('\t');
            let at = u64::from_str_radix(fields.next()?.trim().strip_suffix(':')?, 16).ok()?;
            let word = u32::from_str_radix(fields.next()?.trim(), 16).ok()?;
            Some((at, word))
        })
        .collect();
    let sext = |value: u64, bits: u32| ((value << (64 - bits)) as i64 >> (64 - bits)) as u64;
    let mut reached = Vec::new();
    for window in words.windows(6) {
        let [
            (at, pcalau12i),
            (_, li),
            (_, lu32i),
            (_, lu52i),
            _,
            (_, load),
        ] = window
        else {
            unreachable!()
        };
        // `ld.d $ra, $a0, 0` loads the descriptor's resolver.
        if pcalau12i >> 25 != 0x0d
            || lu32i >> 25 != 0x0b
            || lu52i >> 22 != 0x0c
            || *load != 0x28c0_0081
        {
            continue;
        }
        let page = (at & !0xfff).wrapping_add(sext(u64::from(pcalau12i >> 5 & 0xfffff), 20) << 12);
        let low = sext(u64::from(li >> 10 & 0xfff), 12) & 0xffff_ffff;
        let mid = sext(u64::from(lu32i >> 5 & 0xfffff), 20) << 32 & 0x000f_ffff_0000_0000;
        let offset = low | mid | u64::from(lu52i >> 10 & 0xfff) << 52;
        reached.push(page.wrapping_add(offset));
    }
    reached.sort();
    reached.dedup();
    assert_eq!(reached, slots, "{dump}");
}

/// IFUNCs: IRELATIVE in `.rela.dyn` (glibc's LoongArch loader refuses them
/// in the lazily bound table) and in `.rela.iplt` for a static link.
#[test]
fn ifuncs_resolve_in_dynamic_and_static_images() {
    if !tools() {
        return;
    }
    let la = La::new();
    let src = la.write(
        "ifunc.c",
        r#"
#include <stdio.h>
static int one(void) { return 1; }
static int two(void) { return 2; }
static int (*pick(void))(void) { int (*p)(void) = two; __asm__("" : "+r"(p)); return p; }
int which(void) __attribute__((ifunc("pick")));
int (*addr)(void) = which;
int main(void) { printf("ifunc=%d %d\n", which(), addr()); return which() != 2 || addr() != 2 || one() != 1; }
"#,
    );
    for (name, flags) in [
        ("dyn", &["-O2", "-no-pie"][..]),
        ("pie", &["-O2", "-pie", "-fPIE"]),
        ("static", &["-O2", "-static"]),
        ("static_pie", &["-O2", "-static-pie", "-fPIE"]),
    ] {
        let exe = la.gcc("bald", name, flags, &[&src]);
        la.check(&exe, "ifunc=2 2");
    }
    let dynamic = la.path("dyn");
    let jmprel = readelf(&["-rW"], &dynamic);
    let plt = jmprel.split("'.rela.plt'").nth(1).unwrap_or("");
    assert!(
        !plt.contains("IRELATIVE"),
        "IRELATIVE in the JMPREL table:\n{jmprel}"
    );
}

/// A shared library exports an IFUNC as STT_GNU_IFUNC at its resolver even
/// when relaxation (here R_LARCH_ALIGN padding) moved the resolver: compared
/// with its unrelaxed input address, it looked like a `.iplt` stub, and other
/// modules called the resolver as the function.
#[test]
fn a_relaxed_shared_librarys_ifunc_stays_an_ifunc() {
    if !tools() {
        return;
    }
    let la = La::new();
    let lib = la.write(
        "ifnlib.c",
        r#"
extern int ext(int);
int get(int x) { return ext(x); }
static unsigned ifb(unsigned x) { return x * 3u; }
static void *res(void) { return ifb; }
unsigned ifn(unsigned x) __attribute__((ifunc("res")));
"#,
    );
    let ext = la.write(
        "ifnext.c",
        "int ext(int x) { return x + 1; }
",
    );
    let main = la.write(
        "ifnmain.c",
        "#include <stdio.h>\nunsigned ifn(unsigned);\nint main(void) { printf(\"ifn=%u\\n\", ifn(7u)); }\n",
    );
    let ext = la.gcc("gnu", "libifnext.so", &["-shared", "-fPIC"], &[&ext]);
    let so = la.gcc("bald", "libifn.so", &["-shared", "-fPIC", "-O2"], &[&lib]);
    let syms = readelf(&["--dyn-syms", "-W"], &so);
    let ifn = syms.lines().find(|l| l.ends_with(" ifn")).unwrap_or("");
    assert!(ifn.contains(" IFUNC "), "ifn is not an IFUNC:\n{syms}");
    let exe = la.gcc("gnu", "ifn", &["-no-pie", "-O2"], &[&main, &so, &ext]);
    la.check(&exe, "ifn=21");
}

/// A relaxed export's `.dynsym` size shrinks with the bytes relaxation
/// deleted inside it, as its `.symtab` size does and as GNU ld gives both.
#[test]
fn a_relaxed_exports_dynamic_symbol_size_shrinks() {
    if !tools() {
        return;
    }
    let la = La::new();
    let lib = la.write(
        "relaxsize.c",
        "extern int ext(int);\n\
         static int __attribute__((noinline)) h(int x){return x*7;}\n\
         int glob(int x){ return h(x)+h(x+1)+ext(x+2); }\n\
         int g2(int x){ static int v; v += x; return v + glob(x); }\n",
    );
    let size = |so: &Path, table: &str| -> u64 {
        let syms = readelf(&[table, "-W"], so);
        syms.lines()
            .map(|line| line.split_whitespace().collect::<Vec<_>>())
            .find(|fields| fields.len() == 8 && fields[7] == "g2")
            .unwrap_or_else(|| panic!("no g2 in {table}:\n{syms}"))[2]
            .parse()
            .unwrap()
    };
    let flags = ["-shared", "-fPIC", "-O2", "-nostdlib"];
    let ours = la.gcc("bald", "librelaxsize.so", &flags, &[&lib]);
    let theirs = la.gcc("gnu", "librelaxsize-gnu.so", &flags, &[&lib]);
    let gnu = size(&theirs, "--dyn-syms");
    assert_eq!(size(&ours, "--dyn-syms"), gnu, ".dynsym against GNU ld");
    assert_eq!(size(&ours, "-s"), gnu, ".symtab against GNU ld");
    let object = la.path("relaxsize.o");
    la.object(&lib, &object, &["-fPIC", "-O2"]);
    assert!(gnu < size(&object, "-s"), "nothing relaxed in g2");
}

/// Forced unwinding (`pthread_exit`) runs cleanups in a library's frames and
/// the executable's: `.eh_frame` rebuilt with LoongArch's ADD/SUB label
/// differences, `.gcc_except_table` with its ULEB128 ones, and the
/// `.eh_frame_hdr` search table the unwinder reads.
#[test]
fn unwinding_crosses_a_shared_library() {
    if !tools() {
        return;
    }
    let la = La::new();
    let lib = la.write(
        "unwlib.c",
        r#"
#include <pthread.h>
extern int cleaned;
static void bump(int *p) { cleaned += *p; }
void lib_exit_deep(int depth) {
  int weight __attribute__((cleanup(bump))) = depth + 1;
  if (depth == 0) pthread_exit((void *)7);
  lib_exit_deep(depth - 1);
  __asm__ volatile("" ::: "memory");
}
"#,
    );
    let main = la.write(
        "unwmain.c",
        r#"
#include <pthread.h>
#include <stdio.h>
int cleaned;
void lib_exit_deep(int depth);
static void bump(int *p) { cleaned += *p * 100; }
static void *worker(void *arg) {
  int weight __attribute__((cleanup(bump))) = 1;
  lib_exit_deep((int)(long)arg);
  return 0;
}
int main(void) {
  pthread_t t;
  void *r;
  pthread_create(&t, 0, worker, (void *)3);
  pthread_join(t, &r);
  printf("unwound=%d ret=%ld\n", cleaned, (long)r);
  return !(cleaned == 110 && (long)r == 7);
}
"#,
    );
    la.gcc(
        "bald",
        "libunw.so",
        &["-shared", "-fPIC", "-fexceptions", "-O2"],
        &[&lib],
    );
    let exe = la.gcc(
        "bald",
        "unw",
        &["-O2", "-fexceptions", "-pthread"],
        &[&main, Path::new("-lunw")],
    );
    la.check(&exe, "unwound=110 ret=7");
    let exe = la.gcc(
        "bald",
        "unw_static",
        &["-O2", "-fexceptions", "-pthread", "-static"],
        &[&main, &lib],
    );
    la.check(&exe, "unwound=110 ret=7");
}

/// C++ exceptions thrown in a library and caught in the executable, and the
/// reverse. The host has no LoongArch g++, so clang compiles against the
/// host's libstdc++ headers and the program runs against the sysroot's
/// libstdc++.so.6; skipped when that combination does not compile.
#[test]
fn cxx_exceptions_cross_a_shared_library() {
    if !tools() || !available("clang++") {
        return;
    }
    let libstdcxx = Path::new(SYSROOT).join("lib/libstdc++.so.6");
    if !libstdcxx.exists() {
        return;
    }
    let la = La::new();
    let lib = la.write(
        "exlib.cpp",
        r#"
#include <stdexcept>
struct Guard { int *counter; ~Guard() { ++*counter; } };
int lib_throw(int depth, int *counter) {
  Guard g{counter};
  if (depth == 0) throw std::runtime_error("from-lib");
  return lib_throw(depth - 1, counter) + 1;
}
int lib_catch(int (*cb)(int)) { try { return cb(5); } catch (int v) { return v * 2; } }
"#,
    );
    let main = la.write(
        "exmain.cpp",
        r#"
#include <cstdio>
#include <cstring>
#include <stdexcept>
int lib_throw(int depth, int *counter);
int lib_catch(int (*cb)(int));
static int thrower(int v) { throw v + 1; }
int main() {
  int counter = 0, ok = 0;
  try { lib_throw(3, &counter); }
  catch (const std::runtime_error &e) { ok = std::strcmp(e.what(), "from-lib") == 0; }
  int r = lib_catch(thrower);
  std::printf("caught=%d unwound=%d cb=%d\n", ok, counter, r);
  return !(ok && counter == 4 && r == 12);
}
"#,
    );
    let compile = |src: &Path, extra: &[&str]| -> Option<PathBuf> {
        let o = src.with_extension("o");
        let out = Command::new("clang++")
            .args([
                "--target=loongarch64-linux-gnu",
                &format!("--sysroot={SYSROOT}"),
                "-nostdinc++",
                "-isystem",
                "/usr/include/c++/13",
                "-isystem",
                "/usr/include/x86_64-linux-gnu/c++/13",
                "-O2",
                "-c",
            ])
            .args(extra)
            .arg(src)
            .arg("-o")
            .arg(&o)
            .output()
            .ok()?;
        out.status.success().then_some(o)
    };
    let (Some(lib_o), Some(main_o)) = (compile(&lib, &["-fPIC"]), compile(&main, &[])) else {
        eprintln!("skipping: clang++ cannot compile C++ for loongarch64 here");
        return;
    };
    la.gcc("bald", "libex.so", &["-shared"], &[&lib_o, &libstdcxx]);
    for (name, flags) in [("ex", &[][..]), ("ex_pie", &["-pie"])] {
        let exe = la.gcc(
            "bald",
            name,
            flags,
            &[&main_o, Path::new("-lex"), &libstdcxx, Path::new("-lgcc_s")],
        );
        la.check(&exe, "caught=1 unwound=4 cb=12");
    }
}

/// Relaxation: a static glibc image shrinks exactly as far as mold's (both
/// take the same relaxations with one pass of decisions) and strictly more
/// than with --no-relax, with `pcaddi` and `$tp`-relative rewrites in it.
#[test]
fn relaxation_shrinks_text_like_mold() {
    if !tools() {
        return;
    }
    let la = La::new();
    let src = la.write("hello.c", HELLO_C);
    let text_size = |p: &Path| -> u64 {
        readelf(&["-SW"], p)
            .lines()
            .find(|l| l.contains(" .text "))
            .and_then(|l| {
                let l = &l[l.find(".text").unwrap()..];
                u64::from_str_radix(l.split_whitespace().nth(4)?, 16).ok()
            })
            .unwrap()
    };
    let relaxed = la.gcc("bald", "relaxed", &["-static", "-O2"], &[&src]);
    let plain = la.gcc(
        "bald",
        "plain",
        &["-static", "-O2", "-Wl,--no-relax"],
        &[&src],
    );
    la.check(&relaxed, "ok counter=42");
    la.check(&plain, "ok counter=42");
    assert!(
        text_size(&relaxed) < text_size(&plain),
        "relaxation deleted nothing"
    );
    if mold_dir(&la.t).is_some() {
        let mold = la.gcc("mold", "mold", &["-static", "-O2"], &[&src]);
        assert_eq!(
            text_size(&relaxed),
            text_size(&mold),
            "bald and mold relax a different number of instructions"
        );
    }
    if available(OBJDUMP) {
        let out = Command::new(OBJDUMP)
            .arg("-d")
            .arg(&relaxed)
            .output()
            .unwrap();
        let dis = String::from_utf8_lossy(&out.stdout);
        for insn in ["\tpcaddi ", ", $tp, "] {
            assert!(dis.contains(insn), "no relaxed `{insn}` in the image");
        }
    }
}

const RELAX_S: &str = r"
	.text
	.globl	callee
	.type	callee, @function
callee:
	addi.d	$a0, $a0, 5
	ret
	.size	callee, .-callee
	.globl	relax_entry
	.type	relax_entry, @function
relax_entry:
	addi.d	$sp, $sp, -16
	st.d	$ra, $sp, 8
	.reloc	., R_LARCH_CALL36, callee
	.reloc	., R_LARCH_RELAX
	pcaddu18i	$ra, 0
	jirl	$ra, $ra, 0
	la.local	$t0, data_word
	ld.w	$t1, $t0, 0
	add.d	$a0, $a0, $t1
	la.global	$t0, data_word
	ld.w	$t1, $t0, 0
	add.d	$a0, $a0, $t1
	ld.d	$ra, $sp, 8
	addi.d	$sp, $sp, 16
	.p2align 4
	.reloc	., R_LARCH_CALL36, callee
	.reloc	., R_LARCH_RELAX
	pcaddu18i	$t0, 0
	jirl	$zero, $t0, 0
	.size	relax_entry, .-relax_entry
	.globl	far_addr
	.type	far_addr, @function
far_addr:
	la.global	$a0, far_word
	ret
	.size	far_addr, .-far_addr
	.data
	.globl	data_word
data_word:
	.word	100
	.bss
	.p2align 3
	.space	4194304
	.globl	far_word
far_word:
	.space	8
";

const RELAX_MAIN_C: &str = r#"
#include <stdio.h>
int relax_entry(int);
extern long far_word;
long *far_addr(void);
int main(void) {
  int r = relax_entry(1);
  printf("relax=%d far=%d\n", r, far_addr() == &far_word);
  return r != 211 || far_addr() != &far_word;
}
"#;

/// The rewrites GCC 14 cannot ask for yet — binutils 2.42 puts no
/// R_LARCH_RELAX on `call36` — spelled out with `.reloc`: a `call36` becomes
/// `bl`, a `tail36` `b`, `la.local` and a `la.global` of a local definition
/// become `pcaddi`, a GOT load of an address beyond `pcaddi`'s reach becomes
/// `pcalau12i`+`addi.d`, and R_LARCH_ALIGN trims the padding in front of the
/// tail call. The same instructions mold writes, and the program runs.
#[test]
fn call36_and_got_loads_relax_like_mold() {
    if !tools() {
        return;
    }
    let la = La::new();
    let asm = la.write("relax.s", RELAX_S);
    let main = la.write("relaxmain.c", RELAX_MAIN_C);
    let obj = la.path("relax.o");
    la.object(&asm, &obj, &["-Wa,-mrelax"]);
    for (name, flags) in [("rx", &["-O2"][..]), ("rx_pie", &["-O2", "-pie"])] {
        let exe = la.gcc("bald", name, flags, &[&main, &obj]);
        la.check(&exe, "relax=211 far=1");
        if !available(OBJDUMP) {
            continue;
        }
        assert_eq!(
            mnemonics(&exe, "far_addr"),
            ["pcalau12i", "addi.d", "ret"],
            "{name}"
        );
        let ours = mnemonics(&exe, "relax_entry");
        assert_eq!(
            ours,
            [
                "addi.d", "st.d", "bl", "pcaddi", "ld.w", "add.d", "pcaddi", "ld.w", "add.d",
                "ld.d", "addi.d", "nop", "nop", "nop", "b"
            ],
            "{name}"
        );
        if mold_dir(&la.t).is_some() {
            let mold = la.gcc("mold", &format!("{name}_mold"), flags, &[&main, &obj]);
            for function in ["relax_entry", "far_addr"] {
                assert_eq!(
                    mnemonics(&exe, function),
                    mnemonics(&mold, function),
                    "{name}: mold relaxes {function} differently"
                );
            }
        }
    }
}

const FORMS_S: &str = r#"
	.text
	.globl	forms_abs
forms_abs:
	# la.abs: absolute address in four pieces
	lu12i.w	$a0, %abs_hi20(fdata)
	ori	$a0, $a0, %abs_lo12(fdata)
	lu32i.d	$a0, %abs64_lo20(fdata)
	lu52i.d	$a0, $a0, %abs64_hi12(fdata)
	ret

	.globl	forms_got_abs
forms_got_abs:
	# absolute address of the GOT slot, then load it
	lu12i.w	$a0, %got_hi20(fdata)
	ori	$a0, $a0, %got_lo12(fdata)
	lu32i.d	$a0, %got64_lo20(fdata)
	lu52i.d	$a0, $a0, %got64_hi12(fdata)
	ld.d	$a0, $a0, 0
	ret

	.globl	forms_got_pc64
forms_got_pc64:
	pcalau12i	$a0, %got_pc_hi20(fdata)
	addi.d	$t0, $zero, %got_pc_lo12(fdata)
	lu32i.d	$t0, %got64_pc_lo20(fdata)
	lu52i.d	$t0, $t0, %got64_pc_hi12(fdata)
	ldx.d	$a0, $a0, $t0
	ret

	.globl	forms_ie_abs
forms_ie_abs:
	lu12i.w	$a0, %ie_hi20(ftls)
	ori	$a0, $a0, %ie_lo12(ftls)
	lu32i.d	$a0, %ie64_lo20(ftls)
	lu52i.d	$a0, $a0, %ie64_hi12(ftls)
	ld.d	$a0, $a0, 0
	ldx.w	$a0, $a0, $tp
	ret

	.globl	forms_ie_pc64
forms_ie_pc64:
	pcalau12i	$a0, %ie_pc_hi20(ftls)
	addi.d	$t0, $zero, %ie_pc_lo12(ftls)
	lu32i.d	$t0, %ie64_pc_lo20(ftls)
	lu52i.d	$t0, $t0, %ie64_pc_hi12(ftls)
	ldx.d	$a0, $a0, $t0
	ldx.w	$a0, $a0, $tp
	ret

	.globl	forms_le64
forms_le64:
	lu12i.w	$a0, %le_hi20(ftls)
	ori	$a0, $a0, %le_lo12(ftls)
	lu32i.d	$a0, %le64_lo20(ftls)
	lu52i.d	$a0, $a0, %le64_hi12(ftls)
	ldx.w	$a0, $a0, $tp
	ret

	.globl	forms_pcrel20
forms_pcrel20:
	pcaddi	$a0, %pcrel_20(fdata)
	ret

	.globl	forms_b21
forms_b21:
	move	$a0, $zero
	beqz	$a0, 1f
	addi.w	$a0, $zero, 99
1:	addi.w	$a0, $a0, 3
	ret

	.globl	forms_gd_abs
forms_gd_abs:
	lu12i.w	$a0, %gd_hi20(ftls)
	ori	$a0, $a0, %got_lo12(ftls)
	lu32i.d	$a0, %got64_lo20(ftls)
	lu52i.d	$a0, $a0, %got64_hi12(ftls)
	b	__tls_get_addr

	.globl	forms_gd_pcrel20
forms_gd_pcrel20:
	pcaddi	$a0, %gd_pcrel_20(ftls)
	b	__tls_get_addr

	.data
	.p2align 3
	.globl	fdata
fdata:
	.dword	0x1122334455667788
	.section	.tdata,"awT",@progbits
	.p2align 2
	.globl	ftls
ftls:
	.word	4242
"#;

const FORMS_MAIN_C: &str = r#"
#include <stdio.h>
extern long fdata;
extern __thread int ftls;
long *forms_abs(void);
long *forms_got_abs(void);
long *forms_got_pc64(void);
int forms_ie_abs(void);
int forms_ie_pc64(void);
int forms_le64(void);
long *forms_pcrel20(void);
int forms_b21(void);
int *forms_gd_abs(void);
int *forms_gd_pcrel20(void);
int main(void) {
  int ok = forms_abs() == &fdata && forms_got_abs() == &fdata && forms_got_pc64() == &fdata &&
           forms_ie_abs() == 4242 && forms_ie_pc64() == 4242 && forms_le64() == 4242 &&
           forms_pcrel20() == &fdata && forms_b21() == 3 && ftls == 4242 &&
           forms_gd_abs() == &ftls && forms_gd_pcrel20() == &ftls;
  printf("forms ok=%d\n", ok);
  return !ok;
}
"#;

/// The relocation forms compilers reach only in rarer code models, written
/// out with gas's operators: absolute addresses, absolute and 64-bit
/// PC-relative GOT addresses, initial-exec through both, 64-bit local-exec,
/// general-dynamic by absolute GOT address and by `pcaddi`, PCREL20_S2 and
/// B21 — each checked by the value it produces, against GNU ld's link.
#[test]
fn every_addressing_form_computes_its_value() {
    if !tools() {
        return;
    }
    let la = La::new();
    let asm = la.write("forms.s", FORMS_S);
    let main = la.write("formsmain.c", FORMS_MAIN_C);
    let obj = la.path("forms.o");
    la.object(&asm, &obj, &[]);
    for (ld, name, flags) in [
        ("bald", "forms", &["-no-pie", "-O2"][..]),
        ("bald", "forms_static", &["-static", "-O2"]),
        ("gnu", "forms_gnu", &["-no-pie", "-O2"]),
    ] {
        let exe = la.gcc(ld, name, flags, &[&main, &obj]);
        la.check(&exe, "forms ok=1");
    }
}

/// `-r` keeps every relocation (including the relaxation markers) for the
/// final link to use, `--emit-relocs` keeps them in an executable, and
/// `--gc-sections`/`--icf=all` work on LoongArch objects.
#[test]
fn relocatable_emit_relocs_gc_and_icf() {
    if !tools() {
        return;
    }
    let la = La::new();
    let lib = la.write("lib.c", LIB_C);
    let main = la.write("main.c", MAIN_C);
    let objs: Vec<PathBuf> = [&main, &lib]
        .iter()
        .map(|src| {
            let o = src.with_extension("o");
            la.object(src, &o, &["-O2", "-ffunction-sections", "-fdata-sections"]);
            o
        })
        .collect();
    let combined = la.path("combined.o");
    let out = Command::new(bald_test_support_base::bald_executable())
        .args(["-m", "elf64loongarch", "-r", "-o"])
        .arg(&combined)
        .args(&objs)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "-r failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(readelf(&["-rW"], &combined).contains("R_LARCH_RELAX"));
    let exe = la.gcc("bald", "from_r", &["-static"], &[&combined]);
    la.check(&exe, "main fails=0");
    let exe = la.gcc("gnu", "from_r_gnu", &["-static"], &[&combined]);
    la.check(&exe, "main fails=0");

    let exe = la.gcc(
        "bald",
        "emit",
        &["-static", "-Wl,--emit-relocs"],
        &[&objs[0], &objs[1]],
    );
    la.check(&exe, "main fails=0");
    assert!(readelf(&["-SW"], &exe).contains(".rela.text"));

    let exe = la.gcc(
        "bald",
        "gc_icf",
        &["-static", "-Wl,--gc-sections", "-Wl,--icf=all"],
        &[&objs[0], &objs[1]],
    );
    la.check(&exe, "main fails=0");
}

/// What bald refuses, it refuses by name: mixed float ABIs, a local-exec
/// access in a shared object; the LoongArch emulation is accepted.
#[test]
fn refusals_are_named() {
    if !tools() {
        return;
    }
    let la = La::new();
    let f = la.write("f.c", "int f(int x) { return x + 1; }\n");
    let soft = la.path("soft.o");
    let hard = la.path("hard.o");
    for (o, abi) in [(&soft, "-mabi=lp64s"), (&hard, "-mabi=lp64d")] {
        la.object(&f, o, &["-O2", abi]);
    }
    let bald = bald_test_support_base::bald_executable();
    let link = |args: &[&str], inputs: &[&Path]| {
        Command::new(&bald)
            .args(args)
            .args(inputs)
            .arg("-o")
            .arg(la.path("out.so"))
            .output()
            .unwrap()
    };
    let out = link(&["-shared"], &[&soft, &hard]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("floating-point ABIs"));

    let le = la.write("le.c", "__thread int v; int get(void) { return v; }\n");
    let le_o = la.path("le.o");
    la.object(&le, &le_o, &["-O2", "-ftls-model=local-exec"]);
    let out = link(&["-shared"], &[&le_o]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("R_LARCH_TLS_LE") && stderr.contains("-fPIC"),
        "{stderr}"
    );

    let out = link(&["-m", "elf64loongarch", "-shared"], &[&hard]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A PC-relative address, a call or a PC-relative word bound to an absolute
/// symbol cannot be carried out in a PIE or a shared library (it would land
/// at the load address plus the value): refused, as lld does. A GOT load, a
/// `--defsym` value and a position-dependent executable are fine.
#[test]
fn pc_relative_references_to_absolute_symbols_are_refused_in_pic_output() {
    if !tools() {
        return;
    }
    let la = La::new();
    let bald = bald_test_support_base::bald_executable();
    let link = |args: &[&str], input: &Path| {
        Command::new(&bald)
            .args(["-e", "f"])
            .args(args)
            .arg(input)
            .arg("-o")
            .arg(la.path("out"))
            .output()
            .unwrap()
    };
    let assemble = |name: &str, body: &str| {
        let src = la.write(
            &format!("{name}.s"),
            &format!(
                ".text\n.globl f\nf:\n{body}\nret\n.globl abs1\n.hidden abs1\nabs1 = 0x5000\n"
            ),
        );
        let obj = la.path(&format!("{name}.o"));
        la.object(&src, &obj, &[]);
        obj
    };
    for (name, body, rtype) in [
        (
            "pcala",
            "pcalau12i $a0, %pc_hi20(abs1)\naddi.d $a0, $a0, %pc_lo12(abs1)",
            "R_LARCH_PCALA_HI20",
        ),
        (
            "pcaddi",
            "pcaddi $a0, %pcrel_20(abs1)",
            "R_LARCH_PCREL20_S2",
        ),
        ("call", "bl abs1", "R_LARCH_B26"),
        (
            "word",
            ".reloc ., R_LARCH_32_PCREL, abs1\n.4byte 0",
            "R_LARCH_32_PCREL",
        ),
    ] {
        let obj = assemble(name, body);
        for kind in ["-pie", "-shared"] {
            let out = link(&[kind], &obj);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                !out.status.success()
                    && stderr.contains(&format!("{rtype} cannot refer to absolute symbol `abs1`")),
                "{name} {kind}: {stderr}"
            );
        }
        // Placed within a branch's reach of the symbol.
        let out = link(&["-Ttext=0x10000"], &obj);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let got = assemble(
        "got",
        "pcalau12i $a0, %got_pc_hi20(abs1)\nld.d $a0, $a0, %got_pc_lo12(abs1)",
    );
    let src = la.write(
        "defsym.s",
        ".text\n.globl f\nf:\npcalau12i $a0, %pc_hi20(dabs)\nbl dabs\nret\n",
    );
    let defsym = la.path("defsym.o");
    la.object(&src, &defsym, &[]);
    for (args, obj) in [
        (&["-pie"][..], &got),
        (&["-pie", "--defsym=dabs=0x5000"], &defsym),
    ] {
        let out = link(args, obj);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

/// In a shared library a PC-relative address or word cannot reach a symbol
/// the loader may bind elsewhere: refused, as lld does. Calls through the
/// PLT, -Bsymbolic, protected and hidden symbols, and executables keep
/// linking.
#[test]
fn pc_relative_references_to_preemptible_symbols_are_refused_in_shared_libraries() {
    if !tools() {
        return;
    }
    let la = La::new();
    let assemble = |src: &Path| {
        let obj = src.with_extension("o");
        la.object(src, &obj, &[]);
        obj
    };
    let target = Target {
        header: "",
        ret: "ret",
        call: "bl fn",
        assemble: &assemble,
    };
    check_preemptible_references(
        la.t.dir.path(),
        &target,
        &[
            Reference {
                name: "pcala",
                body: "pcalau12i $a0, %pc_hi20(SYM)\naddi.d $a0, $a0, %pc_lo12(SYM)",
                rtype: "R_LARCH_PCALA_HI20",
            },
            Reference {
                name: "word",
                body: ".reloc ., R_LARCH_32_PCREL, SYM\n.4byte 0",
                rtype: "R_LARCH_32_PCREL",
            },
            Reference {
                name: "dword",
                body: ".reloc ., R_LARCH_64_PCREL, SYM\n.8byte 0",
                rtype: "R_LARCH_64_PCREL",
            },
        ],
    );
}

/// An address built in registers from absolute halves (`la.abs`), or LA64's
/// 32-bit data word, has no dynamic relocation to move it: a PIE or a
/// shared library that points one at its own data is refused, as lld
/// refuses it ("recompile with -fPIC"), instead of being written with the
/// unrelocated address. An absolute symbol and a low fixed-position
/// executable are fine.
#[test]
fn absolute_addresses_of_movable_symbols_are_refused_in_pic_output() {
    if !tools() {
        return;
    }
    let la = La::new();
    let bald = bald_test_support_base::bald_executable();
    let link = |args: &[&str], input: &Path| {
        Command::new(&bald)
            .args(["-e", "f"])
            .args(args)
            .arg(input)
            .arg("-o")
            .arg(la.path("out"))
            .output()
            .unwrap()
    };
    let assemble = |name: &str, text: &str, data: &str| {
        let src = la.write(
            &format!("{name}.s"),
            &format!(
                ".text\n.globl f\nf:\n{text}\nret\n.data\nvar: .word 42\n{data}\n\
                 .globl abs1\nabs1 = 0x5000\n"
            ),
        );
        let obj = la.path(&format!("{name}.o"));
        la.object(&src, &obj, &[]);
        obj
    };
    let hi_lo =
        |sym: &str| format!("lu12i.w $a0, %abs_hi20({sym})\nori $a0, $a0, %abs_lo12({sym})");
    for (name, obj, rtype) in [
        (
            "abs",
            assemble("abs", &hi_lo("var"), ""),
            "R_LARCH_ABS_HI20",
        ),
        (
            "abs64",
            assemble(
                "abs64",
                &format!(
                    "{}\nlu32i.d $a0, %abs64_lo20(var)\nlu52i.d $a0, $a0, %abs64_hi12(var)",
                    hi_lo("var")
                ),
                "",
            ),
            "R_LARCH_ABS",
        ),
        ("word", assemble("word", "", "p32: .word var"), "R_LARCH_32"),
    ] {
        for kind in ["-pie", "-shared"] {
            let out = link(&[kind], &obj);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                !out.status.success() && stderr.contains(rtype) && stderr.contains("-fPIC"),
                "{name} {kind}: {stderr}"
            );
        }
        // Low enough for `lu12i.w`, which sign-extends 32 bits.
        let out = link(&["-Ttext=0x10000"], &obj);
        assert!(
            out.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let constant = assemble("constant", &hi_lo("abs1"), "p32: .word abs1");
    let out = link(&["-pie"], &constant);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A `pcalau12i` pair reaches the page of `target + 0x800` within 2 GiB of
/// its own page, and `lu12i.w`/`ori` a 32-bit signed address. Past that the
/// link fails instead of truncating the high part (GNU ld and lld truncate);
/// the 64-bit sequences of the extreme code model go on to reach anything.
#[test]
fn high_parts_out_of_reach_are_refused() {
    if !tools() {
        return;
    }
    let la = La::new();
    let bald = bald_test_support_base::bald_executable();
    let assemble = |name: &str, text: &str| {
        let src = la.write(
            &format!("{name}.s"),
            &format!(
                ".text\n.globl _start\n_start:\n{text}\nret\n\
                 .section .fardata,\"aw\"\n.globl fardata\nfardata: .quad 1\n\
                 .section .tdata,\"awT\"\nt: .word 1\n"
            ),
        );
        let obj = la.path(&format!("{name}.o"));
        la.object(&src, &obj, &[]);
        obj
    };
    let pcala = "pcalau12i $a0, %pc_hi20(fardata)\naddi.d $a0, $a0, %pc_lo12(fardata)";
    let abs = "lu12i.w $a3, %abs_hi20(fardata)\nori $a3, $a3, %abs_lo12(fardata)";
    let cases = [
        // Text at 0x10000: 0x8000f7f8 + 0x800 is on the last page in
        // reach, 0x8000f800 + 0x800 on the first beyond, though both are
        // less than 2 GiB away.
        (
            "pcala",
            pcala.to_string(),
            "--section-start=.fardata=0x8000f7f8",
            None,
        ),
        (
            "pcala",
            pcala.to_string(),
            "--section-start=.fardata=0x8000f800",
            Some("R_LARCH_PCALA_HI20"),
        ),
        (
            "abs",
            abs.to_string(),
            "--section-start=.fardata=0x7ffff000",
            None,
        ),
        (
            "abs",
            abs.to_string(),
            "--section-start=.fardata=0x80000000",
            Some("R_LARCH_ABS_HI20"),
        ),
        (
            "abs64",
            format!(
                "{abs}\nlu32i.d $a3, %abs64_lo20(fardata)\nlu52i.d $a3, $a3, %abs64_hi12(fardata)"
            ),
            "--section-start=.fardata=0x200000000",
            None,
        ),
        (
            "pcala64",
            "pcalau12i $a0, %pc_hi20(fardata)\naddi.d $t0, $zero, %pc_lo12(fardata)\n\
             lu32i.d $t0, %pc64_lo20(fardata)\nlu52i.d $t0, $t0, %pc64_hi12(fardata)\n\
             add.d $a0, $a0, $t0"
                .to_string(),
            "--section-start=.fardata=0x200000000",
            None,
        ),
        // The upper parts are found by where they are, not by how many
        // relocations come between: other relocations at the same offsets
        // and, for the absolute form, other instructions in between.
        (
            "pcala64_marked",
            "pcalau12i $a0, %pc_hi20(fardata)\n\
             .reloc ., R_LARCH_NONE\n.reloc ., R_LARCH_NONE\n.reloc ., R_LARCH_NONE\n\
             .reloc ., R_LARCH_NONE\n.reloc ., R_LARCH_NONE\n.reloc ., R_LARCH_NONE\n\
             addi.d $t0, $zero, %pc_lo12(fardata)\n\
             lu32i.d $t0, %pc64_lo20(fardata)\nlu52i.d $t0, $t0, %pc64_hi12(fardata)\n\
             add.d $a0, $a0, $t0"
                .to_string(),
            "--section-start=.fardata=0x200000000",
            None,
        ),
        (
            "abs64_apart",
            format!(
                "lu12i.w $a3, %abs_hi20(fardata)\n{}{abs_rest}",
                "pcalau12i $a0, %pc_hi20(_start)\naddi.d $a0, $a0, %pc_lo12(_start)\n".repeat(4),
                abs_rest = "ori $a3, $a3, %abs_lo12(fardata)\nlu32i.d $a3, %abs64_lo20(fardata)\n\
                            lu52i.d $a3, $a3, %abs64_hi12(fardata)"
            ),
            "--section-start=.fardata=0x200000000",
            None,
        ),
        // A `lu32i.d` that is not 8 bytes on does not extend the pair.
        (
            "pcala64_misplaced",
            "pcalau12i $a0, %pc_hi20(fardata)\naddi.d $t0, $zero, %pc_lo12(fardata)\nnop\n\
             lu32i.d $t0, %pc64_lo20(fardata)\nlu52i.d $t0, $t0, %pc64_hi12(fardata)"
                .to_string(),
            "--section-start=.fardata=0x200000000",
            Some("R_LARCH_PCALA_HI20"),
        ),
        (
            "got",
            "pcalau12i $a1, %got_pc_hi20(fardata)\nld.d $a1, $a1, %got_pc_lo12(fardata)"
                .to_string(),
            "--section-start=.got=0x200000000",
            Some("R_LARCH_GOT_PC_HI20"),
        ),
        (
            "ie",
            "pcalau12i $a2, %ie_pc_hi20(t)\nld.d $a2, $a2, %ie_pc_lo12(t)".to_string(),
            "--section-start=.got=0x200000000",
            Some("R_LARCH_TLS_IE_PC_HI20"),
        ),
    ];
    for (name, text, place, refused) in cases {
        let obj = assemble(name, &text);
        let out = Command::new(&bald)
            .args(["-m", "elf64loongarch", "-Ttext=0x10000", place])
            .arg(&obj)
            .arg("-o")
            .arg(la.path("out"))
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        match refused {
            None => assert!(out.status.success(), "{name} {place}: {stderr}"),
            Some(rtype) => assert!(
                !out.status.success() && stderr.contains(&format!("{rtype} against")),
                "{name} {place}: {stderr}"
            ),
        }
    }
}

/// Malformed relocations are refused by name, not by a panic: a field that
/// runs past the end of its section, and an `R_LARCH_ALIGN` asking for an
/// alignment of 2^64 or more.
#[test]
fn malformed_relocations_are_refused() {
    if !tools() {
        return;
    }
    let la = La::new();
    let bald = bald_test_support_base::bald_executable();
    for (name, text, expected) in [
        (
            "oob",
            ".data\nd: .byte 0, 0\n.reloc d+1, R_LARCH_64, _start\n",
            "outside its 2-byte section",
        ),
        (
            "align",
            ".text\nnop\n.reloc _start, R_LARCH_ALIGN, _start+100\n",
            "invalid alignment",
        ),
    ] {
        let src = la.write(
            &format!("{name}.s"),
            &format!(".text\n.globl _start\n_start: nop\nret\n{text}"),
        );
        let obj = la.path(&format!("{name}.o"));
        la.object(&src, &obj, &[]);
        let out = Command::new(&bald)
            .arg(&obj)
            .arg("-o")
            .arg(la.path("out"))
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.code() == Some(1) && stderr.contains(expected),
            "{name}: {:?} {stderr}",
            out.status
        );
    }
}

/// `-Ttext` at the image base (0x120000000) with data placed far above:
/// the headers and the read-only `.got` that precede the text move to the
/// page below it, as GNU ld places the headers, instead of sharing the
/// text's first page, whose mapping hid them and crashed the program.
#[test]
fn text_at_the_image_base_keeps_what_precedes_it_mapped() {
    if !tools() {
        return;
    }
    let la = La::new();
    let src = la.write(
        "ttext.c",
        "extern int a1, a2, a3, a4; extern int arr[];\n\
         extern long fn_far(long);\n\
         long g(long i) { return a1 + a2 * 3 + a3 + a4 + arr[i] + arr[i + 1]; }\n\
         void _start(void) { long r = g(1); r += fn_far(2);\n\
           register long a0 __asm__(\"a0\") = r; register long a7 __asm__(\"a7\") = 93;\n\
           __asm__ volatile(\"syscall 0\" :: \"r\"(a0), \"r\"(a7)); }\n\
         __attribute__((section(\".fard\"))) int a1 = 1, a2 = 2, a3 = 3, a4 = 4;\n\
         __attribute__((section(\".fard\"))) int arr[4] = {5, 6, 7, 8};\n\
         long fn_far(long x) { return x * 10; }\n",
    );
    let obj = la.path("ttext.o");
    la.object(&src, &obj, &["-O2", "-fno-pic", "-mcmodel=extreme"]);
    let exe = la.path("ttext");
    let out = Command::new(bald_test_support_base::bald_executable())
        .args([
            "-static",
            "-Ttext=0x120000000",
            "--section-start=.fard=0x300000000",
            "-o",
        ])
        .arg(&exe)
        .arg(&obj)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(la.run(&exe).status.code(), Some(47));
    let headers = Command::new(READELF).arg("-lW").arg(&exe).output().unwrap();
    let loads: Vec<(u64, u64)> = String::from_utf8_lossy(&headers.stdout)
        .lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            (f.first() == Some(&"LOAD")).then(|| {
                let hex = |s: &str| u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap();
                (hex(f[2]), hex(f[5]))
            })
        })
        .collect();
    for pair in loads.windows(2) {
        assert!(
            (pair[0].0 + pair[0].1).next_multiple_of(0x10000) <= pair[1].0 & !0xffff,
            "{loads:#x?}"
        );
    }
}

/// A pointer in an executable's writable data to a library's protected
/// function is a symbolic dynamic relocation, as on every other target and
/// in GNU ld and lld: not a canonical PLT entry (refused for a protected
/// function), so it equals the library's own address. One in read-only
/// data still takes the canonical entry, here for an ordinary function.
#[test]
fn protected_function_pointers_in_writable_data_are_bound_by_name() {
    if !tools() {
        return;
    }
    let la = La::new();
    let lib = la.write(
        "plib.c",
        "__attribute__((visibility(\"protected\"))) int pfun(void) { return 42; }\n\
         int ext(void) { return 7; }\nvoid *lib_addr(void) { return (void *)pfun; }\n\
         void *lib_ext(void) { return (void *)ext; }\n",
    );
    la.gcc("bald", "libplib.so", &["-shared", "-fPIC", "-O2"], &[&lib]);
    let main = la.write(
        "pmain.c",
        "#include <stdio.h>\nint pfun(void); int ext(void); void *lib_addr(void);\n\
         void *lib_ext(void);\nvoid *ptr = (void *)pfun;\nvoid *const rext = (void *)ext;\n\
         int main(void) { printf(\"%d %d %d\\n\", ptr == lib_addr(), pfun(), rext == lib_ext());\n\
         return 0; }\n",
    );
    for (name, flags) in [
        ("p_nopie", &["-O2", "-no-pie", "-fno-pie"][..]),
        ("p_pie", &["-O2", "-pie", "-fPIE"]),
    ] {
        let exe = la.gcc("bald", name, flags, &[&main, Path::new("-lplib")]);
        la.check(&exe, "1 42 1\n");
    }
}
