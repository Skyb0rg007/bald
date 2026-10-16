//! Big-endian ppc64 (ELFv1) tests.
//!
//! These link real glibc programs with the powerpc64 cross GCC driving bald
//! as its `ld`, and run them under qemu-ppc64 against the cross sysroot. In
//! ELFv1 a function's address is its descriptor in `.opd`, so a call that
//! lands on a descriptor instead of the code, a descriptor that keeps a
//! link-time TOC, or a PLT slot that is not a descriptor copy is a program
//! that crashes, not an odd byte. There is no big-endian C++ compiler in the
//! cross toolchain; C++ is compiled by clang against the little-endian
//! libstdc++ headers (the library's interface is the same) and linked
//! against the sysroot's libstdc++.so.6. Where it is useful the same inputs
//! go through GNU ld too and the outputs are compared. Every test skips
//! cleanly when the toolchain, the sysroot or the emulator is missing.

use std::path::{Path, PathBuf};
use std::process::Command;

use bald_test_support_base::cross::Cross;
use bald_test_support_base::elf_tools::read_at_va;

const SYSROOT: &str = "/usr/powerpc64-linux-gnu";

fn setup() -> Option<Cross> {
    let mut t = Cross::glibc(
        "powerpc64-linux-gnu-",
        &["qemu-ppc64-static", "qemu-ppc64"],
        SYSROOT,
        false,
        "skipping: no powerpc64-linux-gnu toolchain, sysroot or qemu-ppc64",
    )?;
    t.trailing_args = &["-L."];
    Some(t)
}

/// clang's C++ front end for the big-endian target, with the libstdc++
/// headers of the little-endian cross toolchain: `(include, arch include)`.
fn cxx_headers() -> Option<(PathBuf, PathBuf)> {
    let clang = Command::new("clang++")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    let so = Path::new(SYSROOT).join("lib/libstdc++.so.6");
    let root = std::fs::read_dir("/usr/powerpc64le-linux-gnu/include/c++")
        .ok()?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .find(|path| path.join("powerpc64le-linux-gnu").is_dir())?;
    let arch = root.join("powerpc64le-linux-gnu");
    (clang && so.exists()).then_some((root, arch))
}

/// Compile C++ to an object with clang for ELFv1.
fn cxx_object(t: &Cross, (include, arch): &(PathBuf, PathBuf), args: &[&str]) {
    let out = Command::new("clang++")
        .current_dir(t.dir.path())
        .args(["--target=powerpc64-linux-gnu", "-nostdinc++", "-c"])
        .arg("-isystem")
        .arg(include)
        .arg("-isystem")
        .arg(arch)
        .arg("-isystem")
        .arg(Path::new(SYSROOT).join("include"))
        .args(args)
        .output()
        .expect("run clang++");
    assert!(
        out.status.success(),
        "clang++ {args:?} failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The big-endian doubleword at a virtual address.
fn read_u64(t: &Cross, name: &str, addr: u64) -> u64 {
    let bytes = read_at_va(&t.path(name), addr, 8);
    u64::from_be_bytes(bytes.try_into().unwrap())
}

/// Dynamic relocations as sorted `type symbol` pairs, the loader's work
/// without the addresses; relative ones and GNU ld's extras left out.
fn symbolic_relocations(t: &Cross, name: &str) -> Vec<String> {
    let mut out: Vec<String> = t
        .readelf(&["-r"], name)
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let kind = fields.get(2).filter(|k| k.starts_with("R_PPC64_"))?;
            let symbol = fields
                .get(4)
                .filter(|s| !s.starts_with('+'))?
                .split('@')
                .next()?;
            (*kind != "R_PPC64_RELATIVE"
                && !symbol.starts_with("__gmon_start__")
                && !symbol.starts_with("_ITM_")
                && !symbol.starts_with("__tls_get_addr"))
            .then(|| format!("{kind} {symbol}"))
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

const HELLO: &str = r#"
#include <stdio.h>
#include <string.h>
static int counter = 3;
int global_data[4] = {1, 2, 3, 4};
__thread int tls_var = 40;
static __thread int tls_static = 2;
static int twice(int x) { return 2 * x; }
int (*table[])(int) = {twice};
__attribute__((noinline)) int add(int a, int b) { return a + b + counter; }
int main(int argc, char **argv) {
    char buf[64];
    snprintf(buf, sizeof buf, "%d-%d", add(1, 2), global_data[argc]);
    tls_var += tls_static;
    printf("hello %s %zu tls=%d %d\n", buf, strlen(buf), tls_var, table[0](21));
    return tls_var == 42 ? 0 : 1;
}
"#;
const HELLO_OUT: &str = "hello 6-2 3 tls=42 42\n";

/// A static glibc program — libc's own IFUNCs bound by its startup code
/// through `.rela.iplt`, as descriptor copies — and the ABI's fixed points:
/// ELFv1 in e_flags, the entry point and every function symbol a descriptor
/// in `.opd` whose first word is code and whose second is the TOC pointer,
/// `.got[0]` holding `.TOC.` = `.got` + 0x8000.
#[test]
fn static_program_runs_and_keeps_the_descriptor_conventions() {
    let Some(t) = setup() else {
        return;
    };
    t.write("hello.c", HELLO);
    t.cc(&["-O2", "-static", "hello.c", "-o", "static"]);
    t.expect("static", HELLO_OUT);
    let header = t.readelf(&["-h"], "static");
    assert!(header.contains("big endian"), "{header}");
    assert!(header.contains("abiv1"), "{header}");
    assert!(t.readelf(&["-l"], "static").contains("0x0000000010000000"));

    let (opd, opd_size) = t.section("static", ".opd").expect(".opd");
    let (text, text_size) = t.section("static", ".text").expect(".text");
    let (got, _) = t.section("static", ".got").expect(".got");
    let toc = got + 0x8000;
    assert_eq!(
        read_u64(&t, "static", got),
        toc,
        ".got[0] holds the TOC pointer"
    );
    let entry = header
        .lines()
        .find_map(|line| line.trim().strip_prefix("Entry point address:"))
        .and_then(|v| u64::from_str_radix(v.trim().trim_start_matches("0x"), 16).ok())
        .expect("e_entry");
    for (what, descriptor) in [
        ("e_entry", entry),
        ("main", t.symbol("static", "main").unwrap()),
        ("add", t.symbol("static", "add").unwrap()),
    ] {
        assert!(
            (opd..opd + opd_size).contains(&descriptor),
            "{what} ({descriptor:#x}) is not a descriptor in .opd"
        );
        let code = read_u64(&t, "static", descriptor);
        assert!(
            (text..text + text_size).contains(&code),
            "{what}'s descriptor points at {code:#x}, outside .text"
        );
        assert_eq!(read_u64(&t, "static", descriptor + 8), toc, "{what}'s TOC");
    }
}

/// Dynamic executables, position-independent and not, bound eagerly and
/// lazily (every call through the resolver with LD_BIND_NOT): each call into
/// libc goes through a stub that saves r2 at 40(r1) and enters the
/// descriptor the loader copied into `.got.plt`, and lazy binding through
/// the glink stubs the loader finds 32 bytes past DT_PPC64_GLINK. DT_INIT
/// and DT_FINI name descriptors, which the loader calls through.
#[test]
fn dynamic_executables_run_eagerly_and_lazily_bound() {
    let Some(t) = setup() else {
        return;
    };
    t.write("hello.c", HELLO);
    for (exe, flags) in [
        ("pie", &["-pie"][..]),
        ("nopie", &["-no-pie"][..]),
        ("lazy", &["-Wl,-z,lazy"][..]),
        ("now", &["-Wl,-z,now"][..]),
    ] {
        t.cc(&[&["-O2", "hello.c", "-o", exe], flags].concat());
        t.expect(exe, HELLO_OUT);
        let (plt, _) = t.section(exe, ".glink").expect(".glink");
        assert_eq!(t.dynamic_tag(exe, "PPC64_GLINK"), Some(plt + 28), "{exe}");
        assert_eq!(t.dynamic_tag(exe, "PPC64_OPT"), None, "{exe}");
        let (opd, opd_size) = t.section(exe, ".opd").expect(".opd");
        for tag in ["INIT", "FINI"] {
            let value = t.dynamic_tag(exe, tag).expect(tag);
            assert!(
                (opd..opd + opd_size).contains(&value),
                "{exe}: DT_{tag} is not a descriptor"
            );
        }
        // `.plt` holds a descriptor per import after the reserved one.
        let (_, got_plt) = t.section(exe, ".plt").expect(".plt");
        let slots = symbolic_relocations(&t, exe)
            .iter()
            .filter(|r| r.starts_with("R_PPC64_JMP_SLOT"))
            .count() as u64;
        assert!(got_plt >= 24 * (slots + 1), "{exe}: .plt too small");
    }
    let (out, code) = t.run("lazy", &[("LD_BIND_NOT", "1")]);
    assert_eq!((out.as_str(), code), (HELLO_OUT, Some(0)));
}

const LIB: &str = r#"
__thread int lib_tls = 100;
static __thread int lib_local_tls = 5;
__thread int lib_ie __attribute__((tls_model("initial-exec"))) = 9;
int lib_counter = 7;
int lib_get(void) { return lib_tls + lib_local_tls + lib_ie; }
int *lib_addr(void) { return &lib_local_tls; }
void lib_bump(void) { lib_tls++; lib_local_tls++; lib_ie += 2; }
int lib_call(int (*f)(int), int x) { return f(x) + lib_counter; }
static int impl_a(int x) { return x * 3; }
static int impl_b(int x) { return x * 4; }
static void *pick(void) { void *p = (void *)(lib_counter > 5 ? (void *)impl_a : (void *)impl_b); __asm__("" : "+r"(p)); return p; }
int lib_ifunc(int) __attribute__((ifunc("pick")));
int lib_ifunc_twice(int x) { return 2 * lib_ifunc(x); }
int (*lib_ifunc_address(void))(int) { return lib_ifunc; }
"#;

const MAIN: &str = r#"
#include <stdio.h>
#include <pthread.h>
extern __thread int lib_tls;
extern __thread int lib_ie;
extern int lib_counter;
int lib_get(void);
int *lib_addr(void);
void lib_bump(void);
int lib_call(int (*f)(int), int x);
int lib_ifunc(int);
int lib_ifunc_twice(int);
int (*lib_ifunc_address(void))(int);
__thread int exe_tls = 11;
static __thread int exe_static_tls = 22;
static int twice(int x) { return 2 * x; }
static void *thread(void *arg) {
    (void)arg;
    lib_bump();
    exe_tls += 1000;
    return (void *)(long)(lib_get() + exe_tls);
}
int main(void) {
    int ok = 1;
    lib_bump();
    exe_static_tls += 3;
    ok &= lib_tls == 101 && lib_ie == 11;
    ok &= lib_get() == 101 + 6 + 11;
    ok &= *lib_addr() == 6;
    ok &= exe_tls == 11 && exe_static_tls == 25;
    ok &= lib_call(twice, 4) == 8 + lib_counter;
    int (*p)(int) = lib_ifunc;
    ok &= lib_ifunc(2) == 6 && p(3) == 9 && lib_ifunc_twice(1) == 6;
    ok &= p == lib_ifunc_address();
    pthread_t t;
    void *ret;
    pthread_create(&t, 0, thread, 0);
    pthread_join(t, &ret);
    ok &= (long)ret == (101 + 6 + 11) + 1011;
    printf("lib %s %d %ld\n", ok ? "ok" : "BAD", lib_get(), (long)ret);
    return ok ? 0 : 1;
}
"#;
const MAIN_OUT: &str = "lib ok 118 1129\n";

/// Every TLS model in both places it can be, an IFUNC a library calls, and
/// exports, and function pointers compared across the boundary. The library
/// keeps its general- and local-dynamic sequences; an executable rewrites
/// them, and a static link rewrites every one, so no `__tls_get_addr`
/// survives. Libraries and executables from bald and GNU ld pair up either
/// way, and their symbolic dynamic relocations match GNU ld's, the IFUNC's
/// included: like GNU ld, bald leaves it preemptible.
#[test]
fn shared_libraries_tls_and_ifuncs_pair_with_gnu_ld() {
    let Some(t) = setup() else {
        return;
    };
    t.write("lib.c", LIB);
    t.write("main.c", MAIN);
    t.cc(&["-O2", "-fPIC", "-shared", "lib.c", "-o", "libl.so"]);
    t.gnu(&["-O2", "-fPIC", "-shared", "lib.c", "-o", "libg.so"]);
    let lib = symbolic_relocations(&t, "libl.so");
    for kind in ["R_PPC64_DTPMOD64 lib_tls", "R_PPC64_DTPREL64 lib_tls"] {
        assert!(lib.contains(&kind.to_string()), "{kind}: {lib:?}");
    }
    let gnu_lib: Vec<String> = symbolic_relocations(&t, "libg.so");
    assert_eq!(lib, gnu_lib, "the library's dynamic relocations");
    // Preemptible, as in GNU ld: exported as the IFUNC it is.
    assert!(
        t.readelf(&["--dyn-syms"], "libl.so")
            .lines()
            .any(|line| line.ends_with(" lib_ifunc") && !line.contains(" FUNC ")),
        "the library's IFUNC is exported as an IFUNC"
    );
    for (exe, lib, flags) in [
        ("pie", "l", &["-pie"][..]),
        ("nopie", "l", &["-no-pie"][..]),
        ("lazy", "l", &["-no-pie", "-Wl,-z,lazy"][..]),
        ("with_gnu_lib", "g", &["-pie"][..]),
    ] {
        t.cc(&[
            &["-O2", "main.c", "-o", exe, &format!("-l{lib}"), "-lpthread"],
            flags,
        ]
        .concat());
        t.expect(exe, MAIN_OUT);
        assert!(
            symbolic_relocations(&t, exe).contains(&"R_PPC64_TPREL64 lib_tls".to_string()),
            "{exe}: the library's variable is reached through an IE slot"
        );
    }
    t.gnu(&["-O2", "main.c", "-o", "gnu_exe", "-ll", "-lpthread"]);
    t.expect("gnu_exe", MAIN_OUT);
    t.gnu(&[
        "-O2",
        "-pie",
        "main.c",
        "-o",
        "gnu_exe_g",
        "-lg",
        "-lpthread",
    ]);
    assert_eq!(
        symbolic_relocations(&t, "with_gnu_lib"),
        symbolic_relocations(&t, "gnu_exe_g"),
        "the executable's dynamic relocations"
    );

    t.cc(&[
        "-O2",
        "-fPIC",
        "-static",
        "main.c",
        "lib.c",
        "-o",
        "static",
        "-lpthread",
    ]);
    t.expect("static", MAIN_OUT);
    let disassembly = t.view("objdump", &["-d"], "static");
    for function in ["<.lib_get>:", "<.lib_bump>:", "<.thread>:"] {
        let body = disassembly
            .split(function)
            .nth(1)
            .and_then(|rest| rest.split("\n\n").next())
            .unwrap_or_default();
        assert!(!body.is_empty(), "{function} not found");
        assert!(!body.contains("__tls_get_addr"), "{function}:\n{body}");
        assert!(body.contains("r13"), "{function}:\n{body}");
    }
}

const IFUNC: &str = include_str!("fixtures/glibc/ifunc.c");

/// An IFUNC called directly, through a data pointer and through a local
/// pointer, in every kind of executable. Its address is its `.igot`
/// descriptor, which `R_PPC64_JMP_IREL` has the loader (or static startup)
/// fill with a copy of the descriptor the resolver returns.
#[test]
fn ifuncs_resolve_in_static_pie_and_lazy_executables() {
    let Some(t) = setup() else {
        return;
    };
    t.write("ifunc.c", IFUNC);
    for (exe, flags) in [
        ("static", &["-static"][..]),
        ("pie", &["-pie"][..]),
        ("nopie_lazy", &["-no-pie", "-Wl,-z,lazy"][..]),
    ] {
        t.cc(&[&["-O2", "ifunc.c", "-o", exe], flags].concat());
        t.expect(exe, "ifunc 41 41 41 1\n");
    }
    assert!(
        t.readelf(&["-r"], "pie").contains("R_PPC64_JMP_IREL"),
        "the IFUNC's descriptor slot is filled by the loader"
    );
}

/// GCC's `-Os` prologues call `_savegpr0_N` and branch to `_restgpr0_N`,
/// routines the linker provides — big-endian here — only when named.
#[test]
fn register_save_and_restore_routines_are_provided_on_demand() {
    let Some(t) = setup() else {
        return;
    };
    t.write(
        "savres.c",
        r#"
#include <stdio.h>
__attribute__((noinline)) long churn(long *v, int n) {
    long a = 1, b = 2, c = 3, d = 4, e = 5, f = 6, g = 7, h = 8, i = 9, j = 10;
    long k = 11, l = 12, m = 13, o = 14, p = 15, q = 16, r = 17, s = 18;
    for (int t = 0; t < n; t++) {
        a += v[t] * b; b ^= c + v[t]; c += d * a; d -= e; e += f ^ g; f += h;
        g ^= i + a; h += j * b; i -= k; j += l; k ^= m; l += o; m -= p; o += q;
        p ^= r; q += s; r -= a; s += b;
        printf("");
    }
    return a + b + c + d + e + f + g + h + i + j + k + l + m + o + p + q + r + s;
}
int main(void) {
    long v[4] = {1, 2, 3, 4};
    printf("savres %ld\n", churn(v, 4));
    return 0;
}
"#,
    );
    for (exe, flags) in [("savres", &[][..]), ("savres_static", &["-static"][..])] {
        t.cc(&[
            &["-Os", "-Wno-format-zero-length", "savres.c", "-o", exe],
            flags,
        ]
        .concat());
        t.expect(exe, "savres -61238\n");
        assert!(
            t.readelf(&["-s"], exe).contains("_savegpr0_"),
            "{exe}: the routines were not linked"
        );
    }
    t.write("hello.c", HELLO);
    t.cc(&["-O2", "hello.c", "-o", "hello"]);
    assert!(!t.readelf(&["-s"], "hello").contains("_savegpr0_"));
}

/// A relocatable link keeps the descriptors and their relocations, the TLS
/// markers and the ELFv1 flag; its output links and runs with both bald and
/// GNU ld.
#[test]
fn relocatable_output_links_again_with_bald_and_gnu_ld() {
    let Some(t) = setup() else {
        return;
    };
    t.write("lib.c", LIB);
    t.write("main.c", MAIN);
    t.cc(&["-O2", "-fPIC", "-c", "main.c", "lib.c"]);
    t.bald_ok(&["-r", "-o", "combined.o", "main.o", "lib.o"]);
    assert!(t.readelf(&["-h"], "combined.o").contains("abiv1"));
    let relocations = t.readelf(&["-r"], "combined.o");
    for kind in [
        "R_PPC64_TLSGD",
        "R_PPC64_TLSLD",
        "R_PPC64_TOC16_HA",
        "R_PPC64_TOC",
    ] {
        assert!(relocations.contains(kind), "-r dropped {kind}");
    }
    t.cc(&["combined.o", "-o", "from_r", "-lpthread"]);
    t.expect("from_r", MAIN_OUT);
    t.gnu(&["combined.o", "-o", "from_r_gnu", "-lpthread"]);
    t.expect("from_r_gnu", MAIN_OUT);
}

/// Garbage collection works per function: `.opd` is split into one section
/// per descriptor when it is read, so a descriptor lives only while its
/// function is named, and keeps only that function alive. Identical code
/// folds, while each function keeps its own descriptor, so their addresses
/// stay distinct.
#[test]
fn gc_and_icf_work_per_function() {
    let Some(t) = setup() else {
        return;
    };
    t.write(
        "gc.c",
        r#"
#include <stdio.h>
__attribute__((noinline)) int used_a(int x) { return x * 7 + 1; }
__attribute__((noinline)) int used_b(int x) { return x * 7 + 1; }
__attribute__((noinline)) int unused_function(int x) { return x * 99; }
int main(void) {
    int (*volatile a)(int) = used_a;
    int (*volatile b)(int) = used_b;
    printf("gc %d %d %d\n", a(1), b(2), a != b);
    return 0;
}
"#,
    );
    let flags = ["-O2", "-ffunction-sections", "gc.c", "-Wl,--gc-sections"];
    t.cc(&[&flags[..], &["-o", "gc"]].concat());
    t.expect("gc", "gc 8 15 1\n");
    let symbols = t.readelf(&["-s"], "gc");
    assert!(!symbols.contains("unused_function"), "{symbols}");
    t.cc(&[&flags[..], &["-Wl,--icf=all", "-static", "-o", "icf"]].concat());
    t.expect("icf", "gc 8 15 1\n");
    let a = t.symbol("icf", "used_a").unwrap();
    let b = t.symbol("icf", "used_b").unwrap();
    assert_ne!(a, b, "each function keeps its descriptor");
    assert_eq!(
        read_u64(&t, "icf", a),
        read_u64(&t, "icf", b),
        "the identical code folded"
    );
}

const EXC_CPP: &str = r#"
#include <cstdio>
#include <stdexcept>
#include <string>
struct MyErr { int code; };
int deep(int n) { if (n == 0) throw std::runtime_error("boom"); return deep(n - 1); }
int level(int n) { if (n == 2) throw MyErr{42}; return level(n + 1); }
template <int N> __attribute__((noinline)) int shared_template(int x) { return x * N; }
int other_unit(int);
int main() {
    int score = 0;
    try { deep(5); } catch (const std::exception &e) { if (std::string(e.what()) == "boom") score++; }
    try { level(0); } catch (const MyErr &e) { if (e.code == 42) score++; }
    try { throw std::runtime_error("rt"); }
    catch (const std::logic_error &) { }
    catch (const std::runtime_error &) { score++; }
    int (*volatile p)(int) = shared_template<3>;
    if (other_unit(2) == p(2) * 2) score++;
    printf("score=%d\n", score);
    return score == 4 ? 0 : 1;
}
"#;

const EXC_OTHER_CPP: &str = r"
template <int N> __attribute__((noinline)) int shared_template(int x) { return x * N; }
int other_unit(int x) { int (*volatile p)(int) = shared_template<3>; return shared_template<3>(x) + p(x); }
";

const DSO_LIB_CPP: &str = r#"
#include <stdexcept>
struct Base { virtual ~Base() {} virtual int who() { return 0; } };
struct Derived : Base { int v = 7; int who() override { return 1; } };
Base *make() { return new Derived(); }
void do_throw() { throw std::runtime_error("from-lib"); }
"#;

const DSO_MAIN_CPP: &str = r#"
#include <cstdio>
#include <stdexcept>
#include <string>
struct Base { virtual ~Base() {} virtual int who() { return 0; } };
struct Derived : Base { int v = 7; int who() override { return 1; } };
extern Base *make();
extern void do_throw();
int main() {
    int score = 0;
    Base *b = make();
    if (b->who() == 1) score++;
    if (Derived *d = dynamic_cast<Derived *>(b)) { if (d->v == 7) score++; }
    delete b;
    try { do_throw(); } catch (const std::exception &e) { if (std::string(e.what()) == "from-lib") score++; }
    printf("score=%d\n", score);
    return score == 3 ? 0 : 1;
}
"#;

/// C++ exceptions unwind through bald's `.eh_frame` and `.eh_frame_hdr`,
/// within a program and from a library into it, with a template function's
/// COMDAT copies (whose descriptors sit outside their groups) folded to one;
/// and still with `--gc-sections` and `--icf=all`.
#[test]
fn cxx_exceptions_unwind_across_a_library() {
    let Some(t) = setup() else {
        return;
    };
    let Some(headers) = cxx_headers() else {
        eprintln!("skipping: no clang++ or libstdc++ headers for big-endian ppc64 C++");
        return;
    };
    let libstdcxx = Path::new(SYSROOT).join("lib/libstdc++.so.6");
    let libstdcxx = libstdcxx.to_str().unwrap();
    t.write("exc.cpp", EXC_CPP);
    t.write("other.cpp", EXC_OTHER_CPP);
    t.write("dlib.cpp", DSO_LIB_CPP);
    t.write("dmain.cpp", DSO_MAIN_CPP);
    cxx_object(
        &t,
        &headers,
        &["-O2", "-ffunction-sections", "exc.cpp", "other.cpp"],
    );
    cxx_object(&t, &headers, &["-O2", "-fPIC", "dlib.cpp", "dmain.cpp"]);
    for (exe, flags) in [
        ("exc", &[][..]),
        ("exc_pie", &["-pie"][..]),
        ("exc_gc_icf", &["-Wl,--gc-sections", "-Wl,--icf=all"][..]),
    ] {
        t.cc(&[&["exc.o", "other.o", libstdcxx, "-o", exe], flags].concat());
        t.expect(exe, "score=4\n");
    }
    t.cc(&["-shared", "dlib.o", libstdcxx, "-o", "libdlib.so"]);
    t.cc(&["dmain.o", "-ldlib", libstdcxx, "-o", "dmain"]);
    t.expect("dmain", "score=3\n");
    t.gnu(&["exc.o", "other.o", libstdcxx, "-o", "exc_gnu"]);
    assert_eq!(
        symbolic_relocations(&t, "exc"),
        symbolic_relocations(&t, "exc_gnu"),
        "the C++ program's dynamic relocations"
    );
}

/// A library's call to its own export stays interposable through the PLT,
/// so LD_PRELOAD redirects it; and a non-PIE program reads a library's data
/// through a copy relocation, lazily bound.
#[test]
fn interposition_and_copy_relocations() {
    let Some(t) = setup() else {
        return;
    };
    t.write(
        "ilib.c",
        "int helper(int x) { return x + 1; }\nint compute(int x) { return helper(x) * 10; }\n\
         int shared_val = 42;\n",
    );
    t.write("ipre.c", "int helper(int x) { return x + 1000; }\n");
    // A 32-bit absolute word can hold only a copy's address in this image.
    t.write(
        "imain.c",
        "#include <stdio.h>\nint compute(int);\nextern int shared_val;\n\
         extern unsigned int ptr32;\n\
         __asm__(\".data\\n.globl ptr32\\nptr32: .long shared_val\\n.text\\n\");\n\
         int main(void) { printf(\"r=%d %d\\n\", compute(5), *(int *)(unsigned long)ptr32);\n\
         return 0; }\n",
    );
    t.cc(&["-O2", "-fPIC", "-shared", "ilib.c", "-o", "libimain.so"]);
    t.cc(&["-O2", "-fPIC", "-shared", "ipre.c", "-o", "libipre.so"]);
    t.cc(&[
        "-O2",
        "-no-pie",
        "-Wl,-z,lazy",
        "imain.c",
        "-limain",
        "-o",
        "imain",
    ]);
    t.expect("imain", "r=60 42\n");
    assert!(symbolic_relocations(&t, "imain").contains(&"R_PPC64_COPY shared_val".to_string()));
    let preload = t.path("libipre.so");
    let (out, code) = t.run("imain", &[("LD_PRELOAD", preload.to_str().unwrap())]);
    assert_eq!((out.as_str(), code), ("r=10050 42\n", Some(0)));
}

/// Range-extension thunks, with the branch range shrunk to 256 KiB so that
/// ordinary programs need them: TOC long branches to local code and to PLT
/// stubs, in a static and a dynamic program.
#[test]
fn range_extension_thunks_bridge_far_calls() {
    let Some(mut t) = setup() else {
        return;
    };
    t.write("hello.c", HELLO);
    t.cc(&["-O2", "-static", "hello.c", "-o", "near"]);
    t.env = vec![(
        "BALD_INTERNAL_TEST_AARCH64_BRANCH_RANGE",
        (1 << 18).to_string(),
    )];
    t.cc(&["-O2", "-static", "hello.c", "-o", "far"]);
    t.expect("far", HELLO_OUT);
    let text = |exe: &str| t.section(exe, ".text").map(|(_, size)| size);
    assert!(text("far") > text("near"), "no thunks were added");
    t.cc(&["-O2", "hello.c", "-o", "far_dynamic"]);
    t.expect("far_dynamic", HELLO_OUT);
}

/// A thunk to a callee 8 GiB away, beyond the reach of an `addis`/`addi`
/// pair from r2, builds the whole 64-bit offset from the TOC pointer.
#[test]
fn thunks_reach_callees_beyond_two_gigabytes_of_the_toc() {
    let Some(t) = setup() else {
        return;
    };
    t.write(
        "far.s",
        ".section .opd,\"aw\"\n.align 3\n.globl far\nfar: .quad .L.far,.TOC.@tocbase,0\n\
         .globl _start\n_start: .quad .L._start,.TOC.@tocbase,0\n\
         .section .fartext,\"ax\",@progbits\n.L.far: li 3, 42\nblr\n\
         .text\n.L._start: bl far\nnop\nli 0, 1\nsc\n",
    );
    t.write(
        "far.lds",
        "SECTIONS {\n. = 0x10000000;\n.text : { *(.text) }\n. = ALIGN(0x10000);\n\
         .opd : { *(.opd) }\n.got : { *(.got) *(.toc) }\n. = 0x200000000;\n\
         .fartext : { *(.fartext) }\n}\n",
    );
    t.cc(&["-c", "far.s", "-o", "far.o"]);
    t.bald_ok(&["far.o", "-T", "far.lds", "-o", "far"]);
    assert_eq!(t.run("far", &[]).1, Some(42));
}

const SPIE: &str = r#"
/* A freestanding static PIE that relocates itself, as rcrt1.o would. The
   kernel relocates the entry descriptor it reads, so r2 is right on entry. */
typedef unsigned long u64;
typedef struct { long tag; u64 val; } Dyn;
typedef struct { u64 offset, info; long addend; } Rela;

extern const Dyn _DYNAMIC[] __attribute__((visibility("hidden")));
extern const char __ehdr_start[] __attribute__((visibility("hidden")));

static long sys_write(long fd, const void *buf, u64 len) {
    register long r0 __asm__("r0") = 4;
    register long r3 __asm__("r3") = fd;
    register long r4 __asm__("r4") = (long)buf;
    register long r5 __asm__("r5") = (long)len;
    __asm__ volatile("sc" : "+r"(r0), "+r"(r3), "+r"(r4), "+r"(r5) : : "memory", "cr0", "r6",
                     "r7", "r8", "r9", "r10", "r11", "r12");
    return r3;
}

static void sys_exit(long code) {
    register long r0 __asm__("r0") = 1;
    register long r3 __asm__("r3") = code;
    __asm__ volatile("sc" : : "r"(r0), "r"(r3));
    __builtin_unreachable();
}

__attribute__((noinline)) static int answer(void) { return 42; }
static const char message[] = "static-pie ok\n";
/* A pointer to a descriptor, and the descriptor's words: RELATIVE each. */
int (*const table[])(void) = {answer};
const char *const text = message;

void _start(void) {
    u64 base = (u64)__ehdr_start;
    const Rela *rela = 0;
    u64 size = 0;
    for (const Dyn *d = _DYNAMIC; d->tag; d++) {
        if (d->tag == 7) rela = (const Rela *)(base + d->val);
        if (d->tag == 8) size = d->val;
    }
    for (u64 i = 0; rela && i < size / sizeof(Rela); i++)
        if ((rela[i].info & 0xffffffff) == 22)
            *(u64 *)(base + rela[i].offset) = base + rela[i].addend;
    const char *s = text;
    u64 n = 0;
    while (s[n]) n++;
    sys_write(1, s, n);
    sys_exit(table[0]() == 42 ? 0 : 1);
}
"#;

/// A static PIE relocates itself (the cross glibc has no static-PIE startup
/// to test with): the kernel reads the relocated entry descriptor, and the
/// descriptors' code and TOC words and a pointer to one each carry an
/// `R_PPC64_RELATIVE`. And `--emit-relocs` keeps the relocations of a
/// program that still runs.
#[test]
fn static_pie_relocates_itself_and_emit_relocs_keeps_relocations() {
    let Some(t) = setup() else {
        return;
    };
    t.write("spie.c", SPIE);
    t.cc(&[
        "-O2",
        "-fPIE",
        "-fno-stack-protector",
        "-nostdlib",
        "-c",
        "spie.c",
    ]);
    t.bald_ok(&[
        "-static",
        "-pie",
        "--no-dynamic-linker",
        "-o",
        "spie",
        "spie.o",
    ]);
    assert!(
        t.readelf(&["-h"], "spie")
            .contains("DYN (Position-Independent")
    );
    let relative = t
        .readelf(&["-r"], "spie")
        .matches("R_PPC64_RELATIVE")
        .count();
    assert!(relative >= 5, "{relative} relative relocations");
    t.expect("spie", "static-pie ok\n");

    t.write("hello.c", HELLO);
    t.cc(&["-O2", "-Wl,--emit-relocs", "hello.c", "-o", "emit"]);
    t.expect("emit", HELLO_OUT);
    assert!(t.readelf(&["-r"], "emit").contains("R_PPC64_TOC16_HA"));
}

/// GNU ld's emulation accepts both big-endian ABIs; mixing them is invalid.
#[test]
fn elfv2_abi_headers_are_accepted_and_mixed_abis_are_refused() {
    let Some(t) = setup() else {
        return;
    };
    t.write("v1.c", "int v1(void) { return 1; }\n");
    t.write("v2.c", "int v2(void) { return 2; }\n");
    t.cc(&["-O2", "-c", "v1.c"]);
    t.cc(&["-O2", "-mabi=elfv2", "-c", "v2.c"]);
    for (name, abi) in [("v1", "abiv1"), ("v2", "abiv2")] {
        t.bald_ok(&["-m", "elf64ppc", "-r", "-o", "ok.o", &format!("{name}.o")]);
        assert!(t.readelf(&["-h"], "ok.o").contains(abi));
    }
    for inputs in [["v1.o", "v2.o"], ["v2.o", "v1.o"]] {
        let out = t.bald(&["-r", "-o", "out.o", inputs[0], inputs[1]]);
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("incompatible") && stderr.contains("ABI"),
            "{stderr}"
        );
    }
}
