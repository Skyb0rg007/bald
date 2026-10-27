#![cfg(not(windows))]

//! ELF end-to-end tests: hash lto debug.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok, run};
use bald_test_support_base::elf_libc::{
    bald_as_ld, build_id_of, glibc_static_available, link_via_gcc,
};
use bald_test_support_base::elf_tools::readelf_stdout;
use bald_test_support_elf::elf_fixtures::{PLAIN, START_EXIT_STATIC_VALUE, TLS_SETUP};
use bald_test_support_elf::elf_harness::{driver, plain_with, readelf_ok, write_file, x86_64_host};
use std::{
    path::{Path, PathBuf},
    process::Command,
};

/// Where addr2line places the `T` symbol `name`.
fn addr2line(exe: &Path, name: &str) -> String {
    let nm = Command::new("nm").arg(exe).output().expect("nm");
    let addr = String::from_utf8_lossy(&nm.stdout)
        .lines()
        .find(|l| l.ends_with(&format!(" T {name}")))
        .map(|l| l.split_whitespace().next().unwrap().to_string())
        .unwrap_or_else(|| panic!("{name} in symtab"));
    let a2l = Command::new("addr2line")
        .arg("-e")
        .arg(exe)
        .arg(&addr)
        .output()
        .expect("addr2line");
    String::from_utf8_lossy(&a2l.stdout).into_owned()
}

#[test]
fn build_id_note() {
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc not installed",
    ) {
        return;
    }
    // Requested: present, 20 bytes (40 hex), deterministic, content-sensitive.
    let mut t = TestDir::new();
    let a = link_via_gcc(&t, "a.c", "int main(void){return 1;}", &["-Wl,--build-id"]);
    let id_a = build_id_of(&a).expect("build-id present when requested");
    assert_eq!(id_a.len(), 40, "expected 160-bit build id");
    assert_eq!(run(&a).status.code(), Some(1));

    // Same inputs -> same id.
    t = TestDir::new();
    let a2 = link_via_gcc(&t, "a.c", "int main(void){return 1;}", &["-Wl,--build-id"]);
    assert_eq!(
        build_id_of(&a2).as_deref(),
        Some(id_a.as_str()),
        "not deterministic"
    );

    // Different content -> different id.
    t = TestDir::new();
    let b = link_via_gcc(&t, "b.c", "int main(void){return 2;}", &["-Wl,--build-id"]);
    assert_ne!(build_id_of(&b), Some(id_a), "id not content-sensitive");

    // Not requested -> absent.
    t = TestDir::new();
    let c = link_via_gcc(
        &t,
        "c.c",
        "int main(void){return 0;}",
        &["-Wl,--build-id=none"],
    );
    assert_eq!(build_id_of(&c), None, "build-id emitted without request");
}

#[test]
fn build_id_styles_control_length_and_value() {
    // sha1 => 20 bytes, md5/uuid => 16 bytes, 0x<hex> => that exact value.
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc not installed",
    ) {
        return;
    }
    let src = "int main(void){return 0;}";
    let t = TestDir::new();
    let sha1 = link_via_gcc(&t, "s.c", src, &["-Wl,--build-id=sha1"]);
    assert_eq!(
        build_id_of(&sha1).map(|s| s.len()),
        Some(40),
        "sha1 => 20 bytes"
    );
    // Every link writes `out`: read each id before the next link.
    let id = |flags: &[&str]| build_id_of(&link_via_gcc(&t, "m.c", src, flags));
    let md5 = id(&["-Wl,--build-id=md5"]);
    assert_eq!(md5.as_ref().map(|s| s.len()), Some(32), "md5 => 16 bytes");
    let uuid = id(&["-Wl,--build-id=uuid"]);
    assert_eq!(uuid.as_ref().map(|s| s.len()), Some(32), "uuid => 16 bytes");
    // A uuid is random, as in lld: not md5's content hash, and new on every
    // link of the same command (which must not take the cache's null path).
    assert_ne!(uuid, md5);
    assert_ne!(id(&["-Wl,--build-id=uuid"]), uuid, "uuid repeated");
    assert_eq!(id(&["-Wl,--build-id=md5"]), md5);
    // Explicit descriptor emitted verbatim (reproducible builds pin the id).
    let hex = link_via_gcc(
        &t,
        "h.c",
        src,
        &["-Wl,--build-id=0xabababababababababababababababababababab"],
    );
    assert_eq!(
        build_id_of(&hex).as_deref(),
        Some("abababababababababababababababababababab")
    );
    assert_eq!(run(&hex).status.code(), Some(0));
}

/// lld's spellings take lld's lengths (`fast` 8 bytes, `tree` sha1's 20),
/// `sha256` is a real SHA-256 of the output, as in mold, and a spelling
/// nobody knows is an error, as in lld.
#[test]
fn build_id_fast_tree_sha256_and_unknown_styles() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let obj = t.compile("a.s", ".globl _start\n_start: ret\n", &[]);
    for (style, hex_len) in [("fast", 16), ("tree", 40), ("sha1", 40), ("sha256", 64)] {
        let exe = t.link_ok(&[&format!("--build-id={style}")]);
        let id = build_id_of(&exe).unwrap_or_else(|| panic!("{style}: no build ID"));
        assert_eq!(id.len(), hex_len, "{style}: {id}");
        if style == "sha256" {
            let (at, len) = build_id_descriptor(&exe);
            let mut zeroed = std::fs::read(&exe).unwrap();
            zeroed[at..at + len].fill(0);
            let copy = t.path("zeroed");
            std::fs::write(&copy, &zeroed).unwrap();
            let sum = Command::new("sha256sum").arg(&copy).output().unwrap();
            let sum = String::from_utf8_lossy(&sum.stdout);
            assert_eq!(sum.split_whitespace().next(), Some(id.as_str()));
        }
    }
    // Unknown styles follow the selected personality. GNU ld 2.44 prints
    // "warning: unrecognized --build-id style ignored" for each and links
    // without a note; LLD 23 fails with "unknown --build-id style: <style>".
    for style in ["sha512", "SHA1", "bogus"] {
        let flag = format!("--build-id={style}");
        let (exe, out) = t.link(&[&flag]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{flag}: {stderr}");
        assert!(
            stderr.contains("unrecognized --build-id style ignored"),
            "{stderr}"
        );
        assert_eq!(build_id_of(&exe), None, "{flag}");
        let out = Command::new(bald_executable())
            .args(["-flavor", "gnu", "-o"])
            .arg(t.path("lld-out"))
            .arg(&flag)
            .arg(&obj)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "ld.lld {flag} was accepted");
        assert!(stderr.contains("unknown --build-id style"), "{stderr}");
    }
}

#[test]
fn relro_segment_and_bind_now() {
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc not installed",
    ) {
        return;
    }
    let src = "#include <stdio.h>\nint g=5;\nint main(void){printf(\"%d\\n\",g);return g;}";
    let has_relro = |exe: &Path| readelf_stdout(&["-l", "-W"], exe).contains("GNU_RELRO");
    let has_bind_now = |exe: &Path| {
        let t = readelf_stdout(&["-d"], exe);
        t.contains("BIND_NOW") || t.contains("NOW")
    };

    // Default: RELRO present, runs. (Whether the driver also passes -z now is
    // distro-dependent, so we don't assert on BIND_NOW here.)
    let t = TestDir::new();
    let d = link_via_gcc(&t, "r.c", src, &[]);
    assert!(has_relro(&d), "RELRO absent by default");
    assert_eq!(run(&d).status.code(), Some(5));

    // Explicit -z lazy: RELRO but no BIND_NOW (.got.plt stays writable), runs.
    let t = TestDir::new();
    let lz = link_via_gcc(&t, "r.c", src, &["-Wl,-z,lazy"]);
    assert!(has_relro(&lz));
    assert!(!has_bind_now(&lz), "-z lazy must not set BIND_NOW");
    assert_eq!(run(&lz).status.code(), Some(5));

    // -z now: RELRO + BIND_NOW, still runs.
    let t = TestDir::new();
    let n = link_via_gcc(&t, "r.c", src, &["-Wl,-z,now"]);
    assert!(has_relro(&n));
    assert!(has_bind_now(&n), "-z now must set BIND_NOW");
    assert_eq!(run(&n).status.code(), Some(5));

    // -z norelro: no RELRO segment, still runs.
    let t = TestDir::new();
    let x = link_via_gcc(&t, "r.c", src, &["-Wl,-z,norelro"]);
    assert!(!has_relro(&x), "-z norelro should drop the segment");
    assert_eq!(run(&x).status.code(), Some(5));

    // -z now without RELRO still binds eagerly, as in GNU ld and lld.
    let t = TestDir::new();
    let nx = link_via_gcc(&t, "r.c", src, &["-Wl,-z,now,-z,norelro"]);
    assert!(!has_relro(&nx));
    assert!(has_bind_now(&nx), "-z now -z norelro must set BIND_NOW");
    assert_eq!(run(&nx).status.code(), Some(5));
}

#[test]
fn gnu_hash_present_and_lookups_work() {
    // libc resolves environ/__environ (copy-relocated, aliased) in the
    // executable through .gnu.hash.
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc not installed",
    ) {
        return;
    }
    let t = TestDir::new();
    let src = write_file(
        &t,
        "gh.c",
        r#"
#include <stdio.h>
extern char **environ;
int main(void) {
    if (!environ) return 1;              /* copy reloc + alias binding */
    printf("gnu-hash ok\n");
    return 0;
}
"#,
    );
    let exe = t.path("gh.out");
    output_ok(driver(&t, "gcc").arg("-o").arg(&exe).arg(&src), "gcc/bald");

    let text = readelf_stdout(&["-d", "-S"], &exe);
    assert!(
        text.contains("GNU_HASH"),
        "no .gnu.hash / DT_GNU_HASH:\n{text}"
    );

    let res = run(&exe);
    assert_eq!(String::from_utf8_lossy(&res.stdout), "gnu-hash ok\n");
    assert_eq!(res.status.code(), Some(0));
}

#[test]
fn hash_style_controls_sections_tags_and_loader_lookup() {
    if !x86_64_host() {
        return;
    }
    let source = "int main(void) { return 27; }\n";
    for (style, want_sysv, want_gnu) in [
        ("sysv", true, false),
        ("gnu", false, true),
        ("both", true, true),
    ] {
        let t = TestDir::new();
        let flag = format!("-Wl,--hash-style={style}");
        let exe = link_via_gcc(&t, "hash-style.c", source, &[&flag]);
        let text = readelf_ok(&["-S", "-d"], &exe);
        assert_eq!(
            text.contains("(HASH)"),
            want_sysv,
            "wrong SysV hash-table policy for {style}:\n{text}"
        );
        assert_eq!(
            text.contains("(GNU_HASH)"),
            want_gnu,
            "wrong GNU hash-table policy for {style}:\n{text}"
        );
        assert_eq!(run(&exe).status.code(), Some(27));
    }
}

#[test]
fn shared_library_built_by_bald() {
    // Exports, base-relative data, a PLT call into libc and an address-taken
    // import (a symbolic R_X86_64_64), used by a system-linked executable.
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc not installed",
    ) {
        return;
    }
    let t = TestDir::new();
    let libsrc = write_file(
        &t,
        "mathlib.c",
        r"
#include <stdlib.h>
#include <string.h>
static int base = 100;             /* base-relative data */
int add(int a, int b) { return a + b + base; }
int square(int x) { return x * x; }
int callcount(void) { static int c; return ++c; }
void *(*mallocp)(size_t) = malloc; /* address-taken import: symbolic R64 */
void *get_malloc(void) { return (void *)mallocp; }
char *dup3(const char *s) { return strdup(s); } /* PLT call into libc */
",
    );
    let so = t.path("libmath.so");
    output_ok(
        driver(&t, "gcc")
            .args(["-shared", "-fpic", "-o"])
            .arg(&so)
            .arg(&libsrc)
            .args(["-Wl,--soname=libmath.so"]),
        "bald -shared",
    );

    let ret = readelf_stdout(&["-dh", "-W"], &so);
    assert!(ret.contains("DYN"), "not ET_DYN:\n{ret}");
    assert!(ret.contains("libmath.so"), "SONAME missing:\n{ret}");
    assert!(
        !ret.is_empty() && !ret.contains("Error"),
        "readelf errors:\n{ret}"
    );

    let mainsrc = write_file(
        &t,
        "usemath.c",
        r#"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
int add(int, int);
int square(int);
int callcount(void);
void *get_malloc(void);
char *dup3(const char *);
int main(void) {
    if (add(3, 4) != 107) return 1;
    if (square(5) != 25) return 2;
    if (callcount() != 1 || callcount() != 2) return 3;
    if (get_malloc() != (void *)malloc) return 4;   /* symbolic reloc */
    char *d = dup3("hi");
    if (strcmp(d, "hi") != 0) return 5;
    free(d);
    puts("shared ok");
    return 0;
}
"#,
    );
    let exe = t.path("usemath.out");
    let dir = t.dir.path().to_str().unwrap().to_string();
    output_ok(
        Command::new("gcc").arg("-o").arg(&exe).arg(&mainsrc).args([
            "-L",
            &dir,
            "-lmath",
            &format!("-Wl,-rpath,{dir}"),
        ]),
        "link against bald .so",
    );
    let res = Command::new(&exe)
        .env("LD_LIBRARY_PATH", &dir)
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&res.stdout), "shared ok\n");
    assert_eq!(res.status.code(), Some(0));
}

#[test]
fn shared_library_cxx_exceptions_built_by_bald() {
    // Virtual dispatch and exceptions across the boundary of a bald-built
    // C++ library.
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc not installed",
    ) {
        return;
    }
    let t = TestDir::new();
    let libsrc = write_file(
        &t,
        "shape.cpp",
        r#"
#include <stdexcept>
struct Shape { virtual ~Shape() {} virtual double area() const = 0; };
struct Circle : Shape {
    double r;
    Circle(double r): r(r) { if (r < 0) throw std::invalid_argument("neg"); }
    double area() const override { return 3.14159 * r * r; }
};
extern "C" Shape *make_circle(double r) { return new Circle(r); }
extern "C" double shape_area(Shape *s) { return s->area(); }
extern "C" int throws_on_negative(double r) {
    try { Circle c(r); return 0; } catch (std::exception &) { return 1; }
}
"#,
    );
    let so = t.path("libshape.so");
    output_ok(
        driver(&t, "g++")
            .args(["-shared", "-fpic", "-o"])
            .arg(&so)
            .arg(&libsrc),
        "bald C++ -shared",
    );

    let mainsrc = write_file(
        &t,
        "useshape.cpp",
        r#"
#include <cstdio>
#include <cmath>
struct Shape;
extern "C" Shape *make_circle(double);
extern "C" double shape_area(Shape *);
extern "C" int throws_on_negative(double);
int main() {
    if (std::fabs(shape_area(make_circle(2.0)) - 12.56636) > 1e-4) return 1;
    if (throws_on_negative(-1.0) != 1) return 2;
    if (throws_on_negative(3.0) != 0) return 3;
    std::puts("cxx shared ok");
    return 0;
}
"#,
    );
    let exe = t.path("useshape.out");
    let dir = t.dir.path().to_str().unwrap().to_string();
    output_ok(
        Command::new("g++").arg("-o").arg(&exe).arg(&mainsrc).args([
            "-L",
            &dir,
            "-lshape",
            &format!("-Wl,-rpath,{dir}"),
        ]),
        "link against C++ .so",
    );
    let res = Command::new(&exe)
        .env("LD_LIBRARY_PATH", &dir)
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&res.stdout), "cxx shared ok\n");
    assert_eq!(res.status.code(), Some(0));
}

#[test]
fn shared_library_dlopened() {
    // A bald-built .so loaded with dlopen and resolved with dlsym.
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc not installed",
    ) {
        return;
    }
    let t = TestDir::new();
    let libsrc = write_file(
        &t,
        "plug.c",
        "int plugin_answer(void) { return 42; }\nint plugin_double(int x) { return x * 2; }\n",
    );
    let so = t.path("libplug.so");
    output_ok(
        driver(&t, "gcc")
            .args(["-shared", "-fpic", "-o"])
            .arg(&so)
            .arg(&libsrc),
        "gcc/bald",
    );

    let mainsrc = write_file(
        &t,
        "host.c",
        r#"
#include <dlfcn.h>
#include <stdio.h>
int main(void) {
    void *h = dlopen("./libplug.so", RTLD_NOW);
    if (!h) { fprintf(stderr, "%s\n", dlerror()); return 1; }
    int (*ans)(void) = dlsym(h, "plugin_answer");
    int (*dbl)(int) = dlsym(h, "plugin_double");
    if (!ans || !dbl) { fprintf(stderr, "%s\n", dlerror()); return 2; }
    if (ans() != 42 || dbl(21) != 42) return 3;
    dlclose(h);
    puts("dlopen ok");
    return 0;
}
"#,
    );
    let exe = t.path("host.out");
    output_ok(
        Command::new("gcc")
            .arg("-o")
            .arg(&exe)
            .arg(&mainsrc)
            .arg("-ldl"),
        "gcc",
    );
    let res = Command::new(&exe)
        .current_dir(t.dir.path())
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&res.stdout), "dlopen ok\n");
    assert_eq!(res.status.code(), Some(0));
}

#[test]
fn output_is_valid_per_readelf() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("start.s", START_EXIT_STATIC_VALUE, &[]);
    t.compile("val.c", "int exit_code = 3;", PLAIN);
    let exe = t.link_ok(&[]);
    assert_eq!(run(&exe).status.code(), Some(3));

    // readelf must parse headers without complaint.
    let text = readelf_ok(&["-lS"], &exe);
    assert!(text.contains("LOAD"), "no LOAD segments:\n{text}");
    assert!(text.contains("GNU_STACK"), "no GNU_STACK segment:\n{text}");
    assert!(!text.contains("Error"), "readelf errors:\n{text}");
}

#[test]
fn start_stop_encapsulation_symbols() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "main.c",
        r#"
void exit(int code) { __asm__ volatile("syscall" :: "a"(60), "D"(code)); __builtin_unreachable(); }
__attribute__((section("regs"), used)) static int a = 10;
__attribute__((section("regs"), used)) static int b = 30;
extern int __start_regs[], __stop_regs[];
void _start(void) {
    int sum = 0;
    for (int *p = __start_regs; p < __stop_regs; p++) sum += *p;
    /* 2 entries, values 10 + 30, count 2 => exit 42 */
    exit(sum + 2 * (int)(__stop_regs - __start_regs) / 2 * 1);
}
"#,
        PLAIN,
    );
    let exe = t.link_ok(&[]);
    assert_eq!(run(&exe).status.code(), Some(42));
}

#[test]
fn start_stop_sections_survive_gc() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    // The "plugins" section is referenced only via __start_/__stop_ — no
    // relocation points at it, so a naive GC would collect it.
    t.compile(
        "main.c",
        r#"
void exit(int code) { __asm__ volatile("syscall" :: "a"(60), "D"(code)); __builtin_unreachable(); }
__attribute__((section("plugins"), used)) static int p1 = 21;
__attribute__((section("plugins"), used)) static int p2 = 21;
extern int __start_plugins[], __stop_plugins[];
static int unused_fn(void) { return 9; } /* should still be collectable */
void _start(void) {
    (void)unused_fn;
    int sum = 0;
    for (int *p = __start_plugins; p < __stop_plugins; p++) sum += *p;
    exit(sum);
}
"#,
        &plain_with(&["-ffunction-sections", "-fdata-sections"]),
    );
    let exe = t.link_ok(&["--gc-sections"]);
    assert_eq!(run(&exe).status.code(), Some(42));
}

#[test]
fn start_stop_undefined_when_no_such_section() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "main.c",
        r"
extern int __start_nosuchsec[];
void _start(void) { __start_nosuchsec[0] = 1; }
",
        PLAIN,
    );
    let (_, out) = t.link(&[]);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("__start_nosuchsec"), "wrong error: {err}");
}

#[test]
fn slim_lto_object_links_via_autodetected_plugin() {
    if !x86_64_host() {
        return;
    }
    // gcc -flto emits IR only; bald finds the system plugin by itself.
    let mut t = TestDir::new();
    t.compile(
        "f.c",
        r#"
void exit(int code) { __asm__ volatile("syscall" :: "a"(60), "D"(code)); __builtin_unreachable(); }
int f(void) { return 42; }
void _start(void) { exit(f()); }
"#,
        &[
            "-flto",
            "-ffreestanding",
            "-fno-pic",
            "-fno-asynchronous-unwind-tables",
        ],
    );
    let (exe, out) = t.link(&["-no-pie", "--stats"]);
    assert!(
        out.status.success(),
        "LTO link failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stats = String::from_utf8_lossy(&out.stderr);
    assert!(
        stats
            .lines()
            .any(|line| line.contains("lto:") && line.contains("child x")),
        "LTO stats omitted descendant compiler resources:\n{stats}"
    );
    assert!(
        stats.lines().any(|line| line.contains("lto-cleanup:")),
        "LTO stats ended before plugin cleanup:\n{stats}"
    );
    assert_eq!(run(&exe).status.code(), Some(42));
}

#[test]
fn lazy_lto_archive_members_follow_symbol_reachability() {
    if !x86_64_host() {
        return;
    }
    let t = TestDir::new();
    let compile = |name: &str, source: &str, lto: bool| {
        let src = write_file(&t, name, source);
        let obj = src.with_extension("o");
        let mut command = Command::new("gcc");
        command.args([
            "-c",
            "-ffreestanding",
            "-fno-pic",
            "-fno-pie",
            "-fno-asynchronous-unwind-tables",
        ]);
        if lto {
            command.arg("-flto");
        }
        output_ok(
            command.arg("-o").arg(&obj).arg(&src),
            &format!("compile {name}"),
        );
        obj
    };
    let archive = |name: &str, members: &[&Path]| {
        let path = t.path(name);
        output_ok(Command::new("ar").arg("crs").arg(&path).args(members), "ar");
        path
    };
    let link = |name: &str, inputs: &[&Path], extra: &[&str]| {
        let exe = t.path(name);
        output_ok(
            Command::new(env!("CARGO_BIN_EXE_bald"))
                .args(["-no-pie", "-o"])
                .arg(&exe)
                .args(extra)
                .args(inputs),
            &format!("link {name}"),
        );
        exe
    };

    // An archive holding only unreachable IR must not load a plugin at all
    // (the -plugin path is deliberately invalid).
    let plain_main = compile(
        "plain-main.c",
        r#"
void exit(int code) { __asm__ volatile("syscall" :: "a"(60), "D"(code)); __builtin_unreachable(); }
void _start(void) { exit(42); }
"#,
        false,
    );
    let unused = compile(
        "unused.c",
        "int unreachable_lto_definition(void) { return 1; }\n",
        true,
    );
    let unused_archive = archive("libunused-lto.a", &[&unused]);
    let exe = link(
        "unused-lto.out",
        &[&plain_main, &unused_archive],
        &["-plugin", "/nonexistent/liblto_plugin.so"],
    );
    assert_eq!(run(&exe).status.code(), Some(42));

    // Reachability through an ordinary member to an LTO member.
    let chain_main = compile(
        "chain-main.c",
        r#"
extern int bridge(void);
void exit(int code) { __asm__ volatile("syscall" :: "a"(60), "D"(code)); __builtin_unreachable(); }
void _start(void) { exit(bridge()); }
"#,
        false,
    );
    let answer = compile("answer.c", "int answer(void) { return 42; }\n", true);
    let bridge = compile(
        "bridge.c",
        "extern int answer(void); int bridge(void) { return answer(); }\n",
        false,
    );
    // Put the LTO definition before its regular referrer to exercise the
    // fixpoint rather than a positional archive scan.
    let chain_archive = archive("libchain.a", &[&answer, &bridge]);
    let exe = link("transitive-lto.out", &[&chain_main, &chain_archive], &[]);
    assert_eq!(run(&exe).status.code(), Some(42));

    // And from an extracted IR member to a regular one.
    let lto_bridge = compile(
        "lto-bridge.c",
        "extern int regular_answer(void); int lto_bridge(void) { return regular_answer(); }\n",
        true,
    );
    let regular_answer = compile(
        "regular-answer.c",
        "int regular_answer(void) { return 42; }\n",
        false,
    );
    let inverse_main = compile(
        "inverse-main.c",
        r#"
extern int lto_bridge(void);
void exit(int code) { __asm__ volatile("syscall" :: "a"(60), "D"(code)); __builtin_unreachable(); }
void _start(void) { exit(lto_bridge()); }
"#,
        false,
    );
    let inverse_archive = archive("libinverse.a", &[&regular_answer, &lto_bridge]);
    let exe = link(
        "inverse-transitive-lto.out",
        &[&inverse_main, &inverse_archive],
        &[],
    );
    assert_eq!(run(&exe).status.code(), Some(42));

    // An unselected regular member must not preempt the selected IR
    // definition sharing its archive.
    let shadow = compile("shadow.c", "int chosen(void) { return 7; }\n", false);
    let chosen = compile("chosen.c", "int chosen(void) { return 42; }\n", true);
    let choice_main = compile(
        "choice-main.c",
        r#"
extern int chosen(void);
void exit(int code) { __asm__ volatile("syscall" :: "a"(60), "D"(code)); __builtin_unreachable(); }
void _start(void) { exit(chosen()); }
"#,
        false,
    );
    let choice_archive = archive("libchoice.a", &[&chosen, &shadow]);
    let exe = link(
        "selected-lto-wins.out",
        &[&choice_main, &choice_archive],
        &[],
    );
    assert_eq!(run(&exe).status.code(), Some(42));

    // A weak undefined reference extracts nothing, so no plugin is loaded.
    let weak_main = compile(
        "weak-main.c",
        r#"
extern int optional_lto(void) __attribute__((weak));
void exit(int code) { __asm__ volatile("syscall" :: "a"(60), "D"(code)); __builtin_unreachable(); }
void _start(void) { exit(optional_lto ? optional_lto() : 42); }
"#,
        false,
    );
    let optional = compile("optional.c", "int optional_lto(void) { return 7; }\n", true);
    let weak_archive = archive("libweak-lto.a", &[&optional]);
    let exe = link(
        "weak-unreachable-lto.out",
        &[&weak_main, &weak_archive],
        &["-plugin", "/nonexistent/liblto_plugin.so"],
    );
    assert_eq!(run(&exe).status.code(), Some(42));
}

#[test]
fn lto_input_without_plugin_errors_clearly() {
    if !x86_64_host() {
        return;
    }
    // With no plugin available (an unreadable -plugin path), an IR input
    // must fail loudly rather than silently dropping every function.
    let mut t = TestDir::new();
    t.compile(
        "f.c",
        "int f(void) { return 1; } void _start(void) { f(); }",
        &["-flto"],
    );
    let (_, out) = t.link(&["-plugin", "/nonexistent/liblto_plugin.so"]);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr).to_lowercase();
    assert!(
        err.contains("lto") || err.contains("plugin"),
        "error should mention LTO/plugin: {err}"
    );
}

#[test]
fn fat_lto_objects_link_via_their_machine_code() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let src = r#"
void exit(int code) { __asm__ volatile("syscall" :: "a"(60), "D"(code)); __builtin_unreachable(); }
int f(void) { return 42; }
void _start(void) { exit(f()); }
"#;
    let flags = [
        "-flto",
        "-ffat-lto-objects",
        "-ffreestanding",
        "-fno-pic",
        "-fno-asynchronous-unwind-tables",
    ];
    // Not every compiler supports -ffat-lto-objects (older clang); skip if so.
    let probe = write_file(&t, "probe.c", "int x;");
    let ok = Command::new("cc")
        .args(["-c", "-o", t.path("probe.o").to_str().unwrap()])
        .args(flags)
        .arg(&probe)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !ok {
        eprintln!("skipping: cc does not support -ffat-lto-objects");
        return;
    }
    t.compile("main.c", src, &flags);
    let exe = t.link_ok(&[]);
    assert_eq!(run(&exe).status.code(), Some(42));
}

/// Compile `source` with `cc -flto -ffat-lto-objects` plus `flags`, or
/// `None` when the compiler cannot write fat LTO objects.
fn fat_lto_object(t: &mut TestDir, name: &str, source: &str, flags: &[&str]) -> Option<PathBuf> {
    let probe = write_file(t, "fat-probe.c", "int x;");
    let fat = ["-flto", "-ffat-lto-objects"];
    let supported = Command::new("cc")
        .args(["-c", "-o", t.path("fat-probe.o").to_str().unwrap()])
        .args(fat)
        .arg(&probe)
        .output()
        .is_ok_and(|output| output.status.success());
    if !supported {
        eprintln!("skipping: cc does not support -ffat-lto-objects");
        return None;
    }
    Some(t.obj(name, source, &[&fat[..], flags].concat()))
}

#[test]
fn fat_lto_objects_stay_native_without_a_plugin() {
    if !x86_64_host() {
        return;
    }
    // With no -plugin (`gcc -fno-lto`, or `-r` without -flto) GNU ld links
    // a fat object's machine code and never compiles its IR: a relocatable
    // link keeps both instead of turning the object slim.
    let mut t = TestDir::new();
    let Some(fat) = fat_lto_object(&mut t, "fat.c", "int fat(void) { return 42; }\n", &["-O2"])
    else {
        return;
    };
    let out = t.path("fat-r.o");
    output_ok(
        Command::new(bald_executable())
            .arg("-r")
            .arg(&fat)
            .arg("-o")
            .arg(&out),
        "bald -r",
    );
    let symbols = readelf_stdout(&["-sW"], &out);
    assert!(
        symbols
            .lines()
            .any(|line| line.contains("FUNC") && line.ends_with(" fat"))
            && !symbols.contains("__gnu_lto_slim"),
        "{symbols}"
    );
    assert!(readelf_stdout(&["-SW"], &out).contains(".gnu.lto_"));
}

#[test]
fn declining_auto_loaded_lto_plugin_leaves_the_machine_code() {
    if !x86_64_host() {
        return;
    }
    // GCC's plugin refuses to load under -fno-use-linker-plugin. Like GNU
    // ld, bald then links what machine code there is (mold's lto-gcc.sh),
    // and slim IR gets its own diagnostic rather than the plugin's refusal.
    let mut t = TestDir::new();
    let Some(fat) = fat_lto_object(&mut t, "fat.c", "int fat(void) { return 42; }\n", &[]) else {
        return;
    };
    let slim = t.obj("slim.c", "int slim(void) { return 1; }\n", &["-flto"]);
    let output = Command::new(bald_executable())
        .env("COLLECT_GCC_OPTIONS", "'-fno-use-linker-plugin'")
        .args(["-shared", "-o"])
        .arg(t.path("declined.so"))
        .arg(&fat)
        .arg(&slim)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(
        stderr.contains("slim.o") && !stderr.contains("onload failed"),
        "{stderr}"
    );

    let main = t.path("main.c");
    std::fs::write(&main, "int main(void) { return 42; }\n").unwrap();
    let exe = t.path("no-linker-plugin.out");
    output_ok(
        Command::new("cc")
            .arg(format!("-B{}", bald_as_ld(&t).display()))
            .args(["-flto", "-ffat-lto-objects", "-fno-use-linker-plugin", "-o"])
            .arg(&exe)
            .arg(&main),
        "cc -fno-use-linker-plugin",
    );
    assert_eq!(run(&exe).status.code(), Some(42));
}

#[test]
fn gnu_property_notes_merge_with_and_semantics() {
    if !x86_64_host() {
        return;
    }
    // Objects compiled with -fcf-protection carry a GNU_PROPERTY_X86_FEATURE_1_AND
    // note (IBT | SHSTK). The output must carry one *merged* note + a
    // PT_GNU_PROPERTY segment — concatenating input notes is invalid.
    let mut t = TestDir::new();
    t.compile(
        "main.c",
        r#"
void exit(int code) { __asm__ volatile("syscall" :: "a"(60), "D"(code)); __builtin_unreachable(); }
int f(void) { return 42; }
void _start(void) { exit(f()); }
"#,
        &plain_with(&["-fcf-protection=full"]),
    );
    t.compile(
        "g.c",
        "int g(void) { return 1; }",
        &plain_with(&["-fcf-protection=full"]),
    );
    let exe = t.link_ok(&[]);
    assert_eq!(run(&exe).status.code(), Some(42));

    let text = readelf_stdout(&["-n"], &exe);
    assert!(
        text.contains("IBT"),
        "merged note should carry IBT:\n{text}"
    );
    assert!(
        text.contains("SHSTK"),
        "merged note should carry SHSTK:\n{text}"
    );
    let text = readelf_stdout(&["-lW"], &exe);
    assert!(
        text.contains("GNU_PROPERTY"),
        "missing PT_GNU_PROPERTY:\n{text}"
    );
}

#[test]
fn gnu_property_dropped_when_an_input_lacks_it() {
    if !x86_64_host() {
        return;
    }
    // One object without CET protection means the whole image cannot claim
    // it: the AND merge must drop the feature bits (and with them the note).
    let mut t = TestDir::new();
    t.compile(
        "main.c",
        r#"
void exit(int code) { __asm__ volatile("syscall" :: "a"(60), "D"(code)); __builtin_unreachable(); }
void _start(void) { exit(7); }
"#,
        &plain_with(&["-fcf-protection=full"]),
    );
    t.compile(
        "g.c",
        "int g(void) { return 1; }",
        &plain_with(&["-fcf-protection=none"]),
    );
    let exe = t.link_ok(&[]);
    assert_eq!(run(&exe).status.code(), Some(7));
    let text = readelf_stdout(&["-n"], &exe);
    assert!(
        !text.contains("IBT"),
        "IBT must not survive an unprotected input:\n{text}"
    );
}

/// x86 "used" properties (GNU_PROPERTY_X86_ISA_1_USED here) are OR_AND:
/// the values accumulate, but as in GNU ld the property survives only when
/// every input has it, even at zero.
#[test]
fn x86_used_properties_merge_with_or_and_semantics() {
    if !x86_64_host() {
        return;
    }
    let used = |bits: u32| {
        format!(
            ".section .note.gnu.property,\"a\"\n.p2align 3\n.long 4, 16, 5\n.asciz \"GNU\"\n\
             .long 0xc0010002, 4, {bits}\n.p2align 3\n"
        )
    };
    let start = ".text\n.globl _start\n_start: mov $60, %eax\nxor %edi, %edi\nsyscall\n";
    let notes = |first: u32, others: &[(&str, String)]| {
        let mut t = TestDir::new();
        t.compile("a.s", &format!("{start}{}", used(first)), &[]);
        for (name, source) in others {
            t.compile(name, source, &[]);
        }
        readelf_stdout(&["-n"], &t.link_ok(&[]))
    };
    let both = notes(1, &[("b.s", format!(".text\nb: ret\n{}", used(2)))]);
    assert!(
        both.contains("x86 ISA used: x86-64-baseline, x86-64-v2"),
        "the values of inputs that all have the property accumulate:\n{both}"
    );
    let one = notes(1, &[("c.s", ".text\nc: ret\n".to_string())]);
    assert!(
        !one.contains("ISA used"),
        "an input without the property drops it:\n{one}"
    );
    // Every input saying it uses nothing is still said, as GNU ld keeps it.
    let none = notes(0, &[("b.s", format!(".text\nb: ret\n{}", used(0)))]);
    assert!(
        none.contains("x86 ISA used"),
        "a property every input has survives at zero:\n{none}"
    );
}

#[test]
fn debug_sections_reach_the_output_and_addr2line_works() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "dbg.c",
        r#"
void exit(int code) { __asm__ volatile("syscall" :: "a"(60), "D"(code)); __builtin_unreachable(); }
int answer(void) { return 42; }
void _start(void) { exit(answer()); }
"#,
        &plain_with(&["-g"]),
    );
    let exe = t.link_ok(&[]);
    assert_eq!(run(&exe).status.code(), Some(42));

    let text = readelf_stdout(&["-SW"], &exe);
    for want in [".debug_info", ".debug_line", ".debug_str", ".debug_abbrev"] {
        assert!(text.contains(want), "missing {want}:\n{text}");
    }

    // The DWARF must actually resolve.
    let loc = addr2line(&exe, "answer");
    assert!(loc.contains("dbg.c:3"), "addr2line resolved to: {loc}");
}

#[test]
fn strip_debug_keeps_symtab_drops_dwarf() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "dbg.c",
        r#"
void exit(int code) { __asm__ volatile("syscall" :: "a"(60), "D"(code)); __builtin_unreachable(); }
void _start(void) { exit(5); }
"#,
        &plain_with(&["-g"]),
    );
    let exe = t.link_ok(&["-S"]);
    assert_eq!(run(&exe).status.code(), Some(5));
    let text = readelf_stdout(&["-SW"], &exe);
    assert!(!text.contains(".debug_info"), "-S must drop DWARF:\n{text}");
    assert!(text.contains(".symtab"), "-S must keep the symtab:\n{text}");
}

#[test]
fn debug_info_in_pie_binaries() {
    // Debug relocations (R_X86_64_32 between .debug_* sections) must not
    // trip the PIE absolute-relocation diagnostic or grow .rela.dyn — the
    // sections aren't loaded.
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc not installed",
    ) {
        return;
    }
    let t = TestDir::new();
    let exe = link_via_gcc(
        &t,
        "main.c",
        r#"
#include <stdio.h>
int answer(void) { return 40; }
int main(void) { printf("%d\n", answer() + 2); return 0; }
"#,
        &["-g", "-pie", "-fpie"],
    );
    let res = run(&exe);
    assert_eq!(String::from_utf8_lossy(&res.stdout), "42\n");
    assert!(readelf_stdout(&["-SW"], &exe).contains(".debug_info"));
}

#[test]
fn unsupported_debug_relocation_is_rejected_during_output() {
    if !x86_64_host() {
        return;
    }
    // Non-allocated relocations are validated only when applied, with or
    // without debug-section compression, never copied as zero.
    let mut t = TestDir::new();
    t.compile(
        "bad-debug.s",
        r#"
    .globl _start
    .text
_start:
    mov $60, %rax
    xor %edi, %edi
    syscall

    .section .debug_bad,"",@progbits
    .quad 0
    .reloc 0, R_X86_64_RELATIVE64, _start
"#,
        &[],
    );
    for args in [&[][..], &["--compress-debug-sections=zlib"][..]] {
        let (_, out) = t.link(args);
        assert!(!out.status.success(), "unsupported relocation was accepted");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains("unsupported relocation"),
            "unexpected error: {err}"
        );
    }
}

/// gold's `--strip-debug-gdb` keeps only the debug sections gdb 7.4 read
/// (`.debug_abbrev`, `.debug_info`, `.debug_line`, `.debug_str`, ...) and
/// drops the rest of the family, `.debug_aranges` and the pubnames among
/// them, as gold does.
#[test]
fn strip_debug_gdb_keeps_golds_gdb_sections() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "d.c",
        "int f(int x){return x+1;} int main(void){return f(1);}\n",
        &["-g", "-gdwarf-4", "-gpubnames", "-ffreestanding"],
    );
    let names = |exe: &Path| {
        let mut names: Vec<String> = readelf_stdout(&["-SW"], exe)
            .split_whitespace()
            .filter(|word| word.starts_with(".debug_"))
            .map(str::to_string)
            .collect();
        names.sort();
        names
    };
    let all = names(&t.link_ok(&["-e", "main"]));
    assert!(all.iter().any(|name| name == ".debug_aranges"), "{all:?}");
    let exe = t.link_ok(&["-e", "main", "--strip-debug-gdb"]);
    assert_eq!(
        names(&exe),
        [".debug_abbrev", ".debug_info", ".debug_line", ".debug_str"]
    );
}

#[test]
fn compressed_debug_sections_are_decompressed() {
    if !x86_64_host() {
        return;
    }
    // -gz=zlib inputs carry SHF_COMPRESSED debug sections whose relocation
    // offsets refer to the *uncompressed* content. Mixing compressed and
    // plain inputs must still produce working DWARF.
    let mut t = TestDir::new();
    t.compile(
        "cz.c",
        r#"
void exit(int code) { __asm__ volatile("syscall" :: "a"(60), "D"(code)); __builtin_unreachable(); }
int compressed_fn(void) { return 21; }
"#,
        &plain_with(&["-g", "-gz=zlib"]),
    );
    t.compile(
        "plain.c",
        r"
extern void exit(int);
extern int compressed_fn(void);
void _start(void) { exit(compressed_fn() * 2); }
",
        &plain_with(&["-g"]),
    );
    let exe = t.link_ok(&[]);
    assert_eq!(run(&exe).status.code(), Some(42));

    // Output DWARF must be plain (no SHF_COMPRESSED 'C' flag) and resolvable.
    let text = readelf_stdout(&["-SW"], &exe);
    let info_line = text
        .lines()
        .find(|l| l.contains(".debug_info"))
        .expect("no .debug_info");
    assert!(
        !info_line.contains(" C "),
        "output debug info still compressed: {info_line}"
    );

    let loc = addr2line(&exe, "compressed_fn");
    assert!(loc.contains("cz.c:3"), "addr2line resolved to: {loc}");
}

#[test]
fn legacy_zdebug_string_sections_take_debug_names() {
    if !x86_64_host() {
        return;
    }
    // -gz=zlib-gnu writes `.zdebug_*` sections, decompressed at parse. The
    // merged string sections were still named `.zdebug_str` and
    // `.zdebug_line_str`, split from a plain input's `.debug_str`.
    let mut t = TestDir::new();
    let mut source = String::from("int gnu_fn(void) { return 21; }\n");
    // Both the assembler and objcopy may keep an uncompressible section.
    // Supply repeated debug strings while keeping gnu_fn on line one.
    for i in 0..32 {
        source.push_str(&format!(
            "int legacy_compressible_debug_variable_with_a_common_prefix_{i} = {i};\n"
        ));
    }
    let gnu = t.compile("gnu.c", &source, &plain_with(&["-g"]));
    let compressed = Command::new("objcopy")
        .arg("--compress-debug-sections=zlib-gnu")
        .arg(&gnu)
        .status();
    if !compressed.is_ok_and(|status| status.success()) {
        eprintln!("skipping: objcopy cannot write zlib-gnu sections");
        return;
    }
    assert!(readelf_stdout(&["-SW"], &gnu).contains(".zdebug_str"));
    t.compile(
        "plain.c",
        r#"
extern int gnu_fn(void);
void _start(void) { __asm__ volatile("syscall" :: "a"(60), "D"(gnu_fn() * 2)); }
"#,
        &plain_with(&["-g"]),
    );
    let exe = t.link_ok(&[]);
    assert_eq!(run(&exe).status.code(), Some(42));
    let text = readelf_stdout(&["-SW"], &exe);
    assert!(!text.contains(".zdebug_"), "legacy names kept:\n{text}");
    assert_eq!(text.matches(".debug_str ").count(), 1, "{text}");
    let loc = addr2line(&exe, "gnu_fn");
    assert!(loc.contains("gnu.c:1"), "addr2line resolved to: {loc}");
}

#[test]
fn tlsdesc_relaxed_to_local_exec() {
    if !x86_64_host() {
        return;
    }
    // -mtls-dialect=gnu2: lea x@tlsdesc(%rip),%rax; call *(%rax). With every
    // thread-local defined in the link, both relocations relax to LE — no
    // descriptor, no GOT, no runtime helper.
    let mut t = TestDir::new();
    t.compile(
        "main.c",
        &format!(
            r"{TLS_SETUP}
extern int get_tls(void);
extern void bump_tls(int);
void _start(void) {{
    setup_tls();
    if (get_tls() != 30) exit(1);
    bump_tls(12);
    exit(get_tls());  /* 42 */
}}
__thread int desc_var = 30;
"
        ),
        PLAIN,
    );
    t.compile(
        "accessor.c",
        r"
extern __thread int desc_var;
int get_tls(void) { return desc_var; }
void bump_tls(int d) { desc_var += d; }
",
        &["-ffreestanding", "-fpic", "-mtls-dialect=gnu2"],
    );
    let exe = t.link_ok(&[]);
    assert_eq!(run(&exe).status.code(), Some(42));
}

#[test]
fn tlsdesc_import_relaxed_to_initial_exec() {
    // TLSDESC against a __thread variable from a shared library must relax
    // to initial-exec: a GOT slot the loader fills via TPOFF64.
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc not installed",
    ) {
        return;
    }
    let t = TestDir::new();
    let libsrc = write_file(&t, "tlslib.c", "__thread int lib_tls = 40;\n");
    let so = t.path("libtls.so");
    output_ok(
        Command::new("gcc")
            .args(["-shared", "-fpic", "-o"])
            .arg(&so)
            .arg(&libsrc),
        "gcc",
    );

    let mainsrc = write_file(
        &t,
        "main.c",
        r"
extern __thread int lib_tls;
int main(void) {
    lib_tls += 2;
    return lib_tls;   /* 42 */
}
",
    );
    let dir = t.dir.path().to_str().unwrap().to_string();
    let exe = t.path("m.out");
    output_ok(
        driver(&t, "gcc")
            .args(["-mtls-dialect=gnu2", "-o"])
            .arg(&exe)
            .arg(&mainsrc)
            .args(["-L", &dir, "-ltls"]),
        "gcc/bald",
    );
    let res = Command::new(&exe)
        .env("LD_LIBRARY_PATH", &dir)
        .output()
        .unwrap();
    assert_eq!(
        res.status.code(),
        Some(42),
        "stderr: {}",
        String::from_utf8_lossy(&res.stderr)
    );
}

/// Offset and length of the build-id descriptor in `image`.
fn build_id_descriptor(image: &Path) -> (usize, usize) {
    let sections = readelf_stdout(&["-SW"], image);
    let row = sections
        .lines()
        .find_map(|line| line.split_once(".note.gnu.build-id"))
        .unwrap_or_else(|| panic!("no .note.gnu.build-id:\n{sections}"))
        .1;
    // Type Address Off Size ...
    let offset = usize::from_str_radix(row.split_whitespace().nth(2).unwrap(), 16).unwrap();
    let bytes = std::fs::read(image).unwrap();
    let descsz = u32::from_le_bytes(bytes[offset + 4..offset + 8].try_into().unwrap());
    // namesz, descsz, type, then "GNU\0".
    (offset + 16, descsz as usize)
}

#[test]
fn large_streamed_build_id_hashes_every_output_byte() {
    if !elf_x86_64_host() {
        eprintln!("skipping: no x86-64 ELF toolchain");
        return;
    }
    // A fresh output this large is written by the streaming copy, whose
    // workers hash each finished 1-MiB chunk and drop its pages right away.
    // Preparing a fresh output early needs the command to look like a big
    // link: at least 200 inputs, the last 96 holding most of the bytes.
    // Every page is stamped with its index, so a chunk hashed from the wrong
    // place or before its bytes landed changes the id, and the final chunks
    // of the allocated data and of the non-allocated section are partial.
    // The symbol table spans several chunks, which hash beside the copy.
    // On tmpfs or with fewer than eight workers the output is hashed whole
    // instead, and the test still checks the id.
    let mut t = TestDir::new();
    let stamped = |name: &str, len: usize, salt: u64| {
        let mut bytes = vec![0u8; len];
        for (page, chunk) in bytes.chunks_mut(4096).enumerate() {
            let stamp = [(page as u64).to_le_bytes(), salt.to_le_bytes()].concat();
            let n = stamp.len().min(chunk.len());
            chunk[..n].copy_from_slice(&stamp[..n]);
        }
        let path = t.path(name);
        std::fs::write(&path, bytes).unwrap();
        path
    };
    let rodata = stamped("rodata.bin", (260 << 20) + 12345, 1);
    let note = stamped("note.bin", (9 << 20) + 777, 2);
    let symbols: String = (0..100_000)
        .map(|i| format!("local_symbol_{i}:\n"))
        .collect();
    let big = t.compile(
        "big.s",
        &format!(
            ".text\n.globl _start\n_start: mov $60,%eax; xor %edi,%edi; syscall\n{symbols}\
             .section .rodata.big,\"a\",@progbits\n.incbin \"{}\"\n\
             .section .comment.big,\"\",@progbits\n.incbin \"{}\"\n",
            rodata.display(),
            note.display()
        ),
        &[],
    );
    let tiny = t.compile("tiny.s", ".data\n.byte 1\n", &[]);
    let link = |style: &str, out: &Path| {
        output_ok(
            Command::new(bald_executable())
                .env("BALD_CACHE", "0")
                .args(["--no-fork", &format!("--build-id={style}")])
                .args(std::iter::repeat_n(&tiny, 199))
                .arg(&big)
                .arg("-o")
                .arg(out),
            "bald",
        );
        std::fs::read(out).unwrap()
    };
    for (style, len) in [("sha1", 20), ("md5", 16)] {
        let out = t.path(&format!("streamed-{style}"));
        let fresh = link(style, &out);
        let (descriptor, descsz) = build_id_descriptor(&out);
        assert_eq!(descsz, len, "{style} descriptor length");
        let mut zeroed = fresh.clone();
        zeroed[descriptor..descriptor + len].fill(0);
        assert_eq!(
            fresh[descriptor..descriptor + len],
            bald_output_digest::build_id_digest(&zeroed)[..len],
            "{style}: streamed build id differs from a whole-file digest"
        );
        // Relinking over the output reuses it, which never streams.
        assert!(link(style, &out) == fresh, "{style}: reused output differs");
        assert_eq!(run(&out).status.code(), Some(0));
    }
}

/// Whether `out`'s build id is the digest of every other byte of it.
fn assert_build_id_covers(out: &Path, what: &str) {
    let image = std::fs::read(out).unwrap();
    let (descriptor, len) = build_id_descriptor(out);
    let mut zeroed = image.clone();
    zeroed[descriptor..descriptor + len].fill(0);
    assert_eq!(
        image[descriptor..descriptor + len],
        bald_output_digest::build_id_digest(&zeroed)[..len],
        "{what}: build id is not the digest of the output"
    );
}

#[test]
fn build_id_covers_script_data_and_emitted_relocations() {
    if !elf_x86_64_host() {
        eprintln!("skipping: no x86-64 ELF toolchain");
        return;
    }
    // With eight or more workers a multi-MiB image is digested beside the
    // copy, which once ran before script data, fills and --emit-relocs
    // tables were written: the id then ignored them and changed with the
    // thread count.
    let mut t = TestDir::new();
    let big = t.compile(
        "big.s",
        ".text\n.globl _start\n_start: mov $60,%eax; xor %edi,%edi; syscall\n\
         mov big(%rip), %eax\n.data\nbig: .fill 3*1024*1024,1,7\n",
        &[],
    );
    let outputs: Vec<_> = [1u8, 2]
        .iter()
        .map(|value| {
            let script = t.path(&format!("s{value}.ld"));
            std::fs::write(
                &script,
                format!(
                    "SECTIONS {{ . = 0x400000 + SIZEOF_HEADERS;\n\
                     .note.gnu.build-id : {{ *(.note.gnu.build-id) }}\n\
                     .mydata : {{ LONG({value}) QUAD(0x1122334455667788) . = ALIGN(64); }} =0x{value}{value}\n\
                     .text : {{ *(.text*) }}\n.data : {{ *(.data*) }} }}\n"
                ),
            )
            .unwrap();
            let mut per_threads = Vec::new();
            for threads in ["1", "16"] {
                let out = t.path(&format!("out{value}-{threads}"));
                output_ok(
                    Command::new(bald_executable())
                        .env("BALD_CACHE", "0")
                        .args(["--no-fork", "--build-id", "--emit-relocs", "-static"])
                        .arg(format!("--threads={threads}"))
                        .arg("-T")
                        .arg(&script)
                        .arg(&big)
                        .arg("-o")
                        .arg(&out),
                    "bald",
                );
                assert_build_id_covers(&out, &format!("LONG({value}), {threads} threads"));
                per_threads.push(std::fs::read(&out).unwrap());
            }
            assert!(per_threads[0] == per_threads[1], "output depends on threads");
            per_threads.pop().unwrap()
        })
        .collect();
    assert!(outputs[0] != outputs[1]);
}

#[test]
fn streamed_build_id_waits_for_merged_strings_between_copy_jobs() {
    if !elf_x86_64_host() {
        eprintln!("skipping: no x86-64 ELF toolchain");
        return;
    }
    // A streamed copy digests each finished chunk at once. Here `.rodata`
    // places merged strings between two runs of copied sections, inside one
    // copy piece: a chunk holding them was hashed before they landed.
    let mut t = TestDir::new();
    let sections = |prefix: &str, count: usize| -> String {
        (0..count)
            .map(|i| {
                format!(
                    ".section .rodata.{prefix}{i},\"a\"\n.fill 65536,1,{}\n",
                    i * 7 % 251 + 1
                )
            })
            .collect()
    };
    let qa = t.compile("qa.s", &sections("qa", 16), &[]);
    let qc = t.compile("qc.s", &sections("qc", 40), &[]);
    let huge_bin = t.path("huge.bin");
    std::fs::write(&huge_bin, vec![0x33u8; 300 << 20]).unwrap();
    let main = t.compile(
        "m.s",
        &format!(
            ".text\n.globl _start\n_start: mov $60,%eax; xor %edi,%edi; syscall\n\
             .section .data.huge,\"aw\"\n.incbin \"{}\"\n",
            huge_bin.display()
        ),
        &[],
    );
    std::fs::remove_file(&huge_bin).unwrap();
    let script = t.path("midq.ld");
    std::fs::write(
        &script,
        "SECTIONS { . = 0x400000 + SIZEOF_HEADERS;\n\
         .note.gnu.build-id : { *(.note.gnu.build-id) }\n.text : { *(.text*) }\n\
         .rodata : { KEEP(*(.rodata.qa*)) KEEP(*(.rodata.str*)) KEEP(*(.rodata.qc*)) }\n\
         .data : { KEEP(*(.data*)) } }\n",
    )
    .unwrap();
    for tag in ["x", "y"] {
        let strings: String = (0..40_000)
            .map(|i| format!(".asciz \"string-number-{i:08}-{}\"\n", tag.repeat(16)))
            .collect();
        let strings = t.compile(
            &format!("p{tag}.s"),
            &format!(".section .rodata.str1.1,\"aMS\",@progbits,1\n{strings}"),
            &[],
        );
        let out = t.path(&format!("out-{tag}"));
        output_ok(
            Command::new(bald_executable())
                .env("BALD_CACHE", "0")
                .args(["--no-fork", "--build-id", "-static", "--gc-sections"])
                .args(["--threads=16", "-T"])
                .arg(&script)
                .args([&main, &qa, &strings, &qc])
                .arg("-o")
                .arg(&out),
            "bald",
        );
        assert_build_id_covers(&out, tag);
        std::fs::remove_file(&out).unwrap();
    }
}
