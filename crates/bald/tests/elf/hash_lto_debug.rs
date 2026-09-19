#![cfg(not(windows))]

//! ELF end-to-end tests: hash lto debug.

use bald_test_support_base::elf_core::*;
use bald_test_support_elf::elf_fixtures::*;
use bald_test_support_base::elf_libc::*;
use bald_test_support_base::elf_tools::readelf;
use std::{path::Path, process::Command};

#[test]
fn build_id_note() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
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
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // The --build-id style selects the descriptor: sha1 => 20 bytes, md5/uuid
    // => 16 bytes, and 0x<hex> => that exact value. bald used to ignore the
    // style and always emit 20 bytes of content hash.
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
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
    let md5 = link_via_gcc(&t, "m.c", src, &["-Wl,--build-id=md5"]);
    assert_eq!(
        build_id_of(&md5).map(|s| s.len()),
        Some(32),
        "md5 => 16 bytes"
    );
    let uuid = link_via_gcc(&t, "u.c", src, &["-Wl,--build-id=uuid"]);
    assert_eq!(
        build_id_of(&uuid).map(|s| s.len()),
        Some(32),
        "uuid => 16 bytes"
    );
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

#[test]
fn relro_segment_and_bind_now() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    let src = "#include <stdio.h>\nint g=5;\nint main(void){printf(\"%d\\n\",g);return g;}";
    let has_relro = |exe: &Path| -> bool {
        let out = Command::new(readelf())
            .args(["-l", "-W"])
            .arg(exe)
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).contains("GNU_RELRO")
    };
    let has_bind_now = |exe: &Path| -> bool {
        let out = Command::new(readelf()).arg("-d").arg(exe).output().unwrap();
        let t = String::from_utf8_lossy(&out.stdout);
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
}

#[test]
fn gnu_hash_present_and_lookups_work() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // .gnu.hash must be emitted for dynamic output and be usable: glibc
    // prefers it over .hash, and a shared library resolving a symbol the
    // executable exports (a copy-relocated data symbol and its alias) goes
    // through it. environ/__environ is exactly that case.
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    let t = TestDir::new();
    let src = t.path("gh.c");
    std::fs::write(
        &src,
        r#"
#include <stdio.h>
extern char **environ;
int main(void) {
    if (!environ) return 1;              /* copy reloc + alias binding */
    printf("gnu-hash ok\n");
    return 0;
}
"#,
    )
    .unwrap();
    let exe = t.path("gh.out");
    let bdir = bald_as_ld(&t);
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .arg("-o")
        .arg(&exe)
        .arg(&src)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let s = Command::new(readelf())
        .args(["-d", "-S"])
        .arg(&exe)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&s.stdout);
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
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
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
        let out = Command::new(readelf())
            .args(["-S", "-d"])
            .arg(&exe)
            .output()
            .unwrap();
        assert!(out.status.success());
        let text = String::from_utf8_lossy(&out.stdout);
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
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // bald builds a .so (exported dynsym, local base-relative data, a PLT
    // call into libc, and an address-taken libc import that must go through a
    // symbolic R_X86_64_64 for process-wide pointer equality). A separate
    // executable links against it with the system linker and runs it.
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    let t = TestDir::new();
    let libsrc = t.path("mathlib.c");
    std::fs::write(
        &libsrc,
        r#"
#include <stdlib.h>
static int base = 100;             /* base-relative data */
int add(int a, int b) { return a + b + base; }
int square(int x) { return x * x; }
int callcount(void) { static int c; return ++c; }
void *(*mallocp)(size_t) = malloc; /* address-taken import: symbolic R64 */
void *get_malloc(void) { return (void *)mallocp; }
char *dup3(const char *s) { return strdup(s); } /* PLT call into libc */
"#,
    )
    .unwrap();
    let so = t.path("libmath.so");
    let bdir = bald_as_ld(&t);
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-shared", "-fpic", "-o"])
        .arg(&so)
        .arg(&libsrc)
        .args(["-Wl,--soname=libmath.so"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "bald -shared failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // readelf sanity: it is an ET_DYN with a SONAME and no interpreter.
    let re = Command::new(readelf())
        .args(["-dh", "-W"])
        .arg(&so)
        .output()
        .unwrap();
    let ret = String::from_utf8_lossy(&re.stdout);
    assert!(ret.contains("DYN"), "not ET_DYN:\n{ret}");
    assert!(ret.contains("libmath.so"), "SONAME missing:\n{ret}");
    assert!(
        !re.stdout.is_empty() && !ret.contains("Error"),
        "readelf errors:\n{ret}"
    );

    let mainsrc = t.path("usemath.c");
    std::fs::write(
        &mainsrc,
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
    )
    .unwrap();
    let exe = t.path("usemath.out");
    let dir = t.dir.path().to_str().unwrap().to_string();
    let out = Command::new("gcc")
        .arg("-o")
        .arg(&exe)
        .arg(&mainsrc)
        .args(["-L", &dir, "-lmath", &format!("-Wl,-rpath,{dir}")])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "link against bald .so failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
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
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // A C++ shared library built by bald: virtual dispatch and exceptions
    // thrown/caught across the .so boundary (exercises .eh_frame, vtables,
    // RTTI and the libstdc++/libgcc_s DT_NEEDED chain).
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    let t = TestDir::new();
    let libsrc = t.path("shape.cpp");
    std::fs::write(
        &libsrc,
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
    )
    .unwrap();
    let so = t.path("libshape.so");
    let bdir = bald_as_ld(&t);
    let out = Command::new("g++")
        .arg(format!("-B{}", bdir.display()))
        .args(["-shared", "-fpic", "-o"])
        .arg(&so)
        .arg(&libsrc)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "bald C++ -shared failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let mainsrc = t.path("useshape.cpp");
    std::fs::write(
        &mainsrc,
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
    )
    .unwrap();
    let exe = t.path("useshape.out");
    let dir = t.dir.path().to_str().unwrap().to_string();
    let out = Command::new("g++")
        .arg("-o")
        .arg(&exe)
        .arg(&mainsrc)
        .args(["-L", &dir, "-lshape", &format!("-Wl,-rpath,{dir}")])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "link against C++ .so failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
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
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // A bald-built .so loaded at runtime via dlopen and its symbols resolved
    // with dlsym — the loader path that does not go through the static linker.
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    let t = TestDir::new();
    let libsrc = t.path("plug.c");
    std::fs::write(
        &libsrc,
        "int plugin_answer(void) { return 42; }\nint plugin_double(int x) { return x * 2; }\n",
    )
    .unwrap();
    let so = t.path("libplug.so");
    let bdir = bald_as_ld(&t);
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-shared", "-fpic", "-o"])
        .arg(&so)
        .arg(&libsrc)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let mainsrc = t.path("host.c");
    std::fs::write(
        &mainsrc,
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
    )
    .unwrap();
    let exe = t.path("host.out");
    let out = Command::new("gcc")
        .arg("-o")
        .arg(&exe)
        .arg(&mainsrc)
        .arg("-ldl")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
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
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile("start.s", START_EXIT_STATIC_VALUE, &[]);
    t.compile("val.c", "int exit_code = 3;", PLAIN);
    let exe = t.link_ok(&[]);
    assert_eq!(run(&exe).status.code(), Some(3));

    // readelf must parse headers without complaint.
    let out = Command::new(readelf())
        .arg("-lS")
        .arg(&exe)
        .output()
        .expect("readelf");
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("LOAD"), "no LOAD segments:\n{text}");
    assert!(text.contains("GNU_STACK"), "no GNU_STACK segment:\n{text}");
    assert!(!text.contains("Error"), "readelf errors:\n{text}");
}

#[test]
fn start_stop_encapsulation_symbols() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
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
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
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
        &[
            "-ffreestanding",
            "-fno-pic",
            "-fno-asynchronous-unwind-tables",
            "-ffunction-sections",
            "-fdata-sections",
        ],
    );
    let exe = t.link_ok(&["--gc-sections"]);
    assert_eq!(run(&exe).status.code(), Some(42));
}

#[test]
fn start_stop_undefined_when_no_such_section() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "main.c",
        r#"
extern int __start_nosuchsec[];
void _start(void) { __start_nosuchsec[0] = 1; }
"#,
        PLAIN,
    );
    let (_, out) = t.link(&[]);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("__start_nosuchsec"), "wrong error: {err}");
}

#[test]
fn slim_lto_object_links_via_autodetected_plugin() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // Default gcc -flto emits a slim object (IR only). bald auto-detects the
    // system LTO plugin, drives it to recompile the IR, and links a real
    // executable — no -plugin flag needed for a direct invocation.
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
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let t = TestDir::new();
    let compile = |name: &str, source: &str, lto: bool| {
        let src = t.path(name);
        let obj = src.with_extension("o");
        std::fs::write(&src, source).unwrap();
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
        let out = command.arg("-o").arg(&obj).arg(&src).output().unwrap();
        assert!(
            out.status.success(),
            "compile failed for {name}:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        obj
    };
    let archive = |name: &str, members: &[&Path]| {
        let path = t.path(name);
        let out = Command::new("ar")
            .arg("crs")
            .arg(&path)
            .args(members)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "archive failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        path
    };
    let link = |name: &str, inputs: &[&Path], extra: &[&str]| {
        let exe = t.path(name);
        let out = Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(["-no-pie", "-o"])
            .arg(&exe)
            .args(extra)
            .args(inputs)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "link failed for {name}:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        exe
    };

    // An archive containing only unreachable IR must not require or load an
    // LTO plugin at all. Before lazy IR selection Bald offered every archive
    // member to the plugin, so the deliberately invalid plugin path failed
    // this otherwise completely ordinary link.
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

    // Reachability can pass through an ordinary member before it reaches an
    // LTO member. The pre-plugin fixpoint must therefore include both kinds
    // of archive summary even though it discards only unreachable IR.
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

    // The inverse edge matters too: an extracted IR member can make a
    // regular archive member live. That regular definition must be visible
    // to plugin resolution and must remain available to final extraction.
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

    // An unselected regular member must not preempt the earlier, selected IR
    // definition merely because both happen to share an archive. The member
    // remains lazy through final resolution, where the generated IR object
    // satisfies the reference first.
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

    // A weak undefined reference does not extract an archive member. Keep an
    // invalid plugin path here as a stronger assertion that the unreachable
    // IR member was discarded before plugin discovery or loading.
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
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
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
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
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
    let probe = t.path("probe.c");
    std::fs::write(&probe, "int x;").unwrap();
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

#[test]
fn gnu_property_notes_merge_with_and_semantics() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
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
        &[
            "-ffreestanding",
            "-fno-pic",
            "-fno-asynchronous-unwind-tables",
            "-fcf-protection=full",
        ],
    );
    t.compile(
        "g.c",
        "int g(void) { return 1; }",
        &[
            "-ffreestanding",
            "-fno-pic",
            "-fno-asynchronous-unwind-tables",
            "-fcf-protection=full",
        ],
    );
    let exe = t.link_ok(&[]);
    assert_eq!(run(&exe).status.code(), Some(42));

    let notes = Command::new(readelf())
        .arg("-n")
        .arg(&exe)
        .output()
        .expect("readelf");
    let text = String::from_utf8_lossy(&notes.stdout);
    assert!(
        text.contains("IBT"),
        "merged note should carry IBT:\n{text}"
    );
    assert!(
        text.contains("SHSTK"),
        "merged note should carry SHSTK:\n{text}"
    );
    let phdrs = Command::new(readelf())
        .arg("-lW")
        .arg(&exe)
        .output()
        .expect("readelf");
    let text = String::from_utf8_lossy(&phdrs.stdout);
    assert!(
        text.contains("GNU_PROPERTY"),
        "missing PT_GNU_PROPERTY:\n{text}"
    );
}

#[test]
fn gnu_property_dropped_when_an_input_lacks_it() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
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
        &[
            "-ffreestanding",
            "-fno-pic",
            "-fno-asynchronous-unwind-tables",
            "-fcf-protection=full",
        ],
    );
    t.compile(
        "g.c",
        "int g(void) { return 1; }",
        &[
            "-ffreestanding",
            "-fno-pic",
            "-fno-asynchronous-unwind-tables",
            "-fcf-protection=none",
        ],
    );
    let exe = t.link_ok(&[]);
    assert_eq!(run(&exe).status.code(), Some(7));
    let notes = Command::new(readelf())
        .arg("-n")
        .arg(&exe)
        .output()
        .expect("readelf");
    let text = String::from_utf8_lossy(&notes.stdout);
    assert!(
        !text.contains("IBT"),
        "IBT must not survive an unprotected input:\n{text}"
    );
}

#[test]
fn debug_sections_reach_the_output_and_addr2line_works() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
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
        &[
            "-ffreestanding",
            "-fno-pic",
            "-fno-asynchronous-unwind-tables",
            "-g",
        ],
    );
    let exe = t.link_ok(&[]);
    assert_eq!(run(&exe).status.code(), Some(42));

    let secs = Command::new(readelf())
        .arg("-SW")
        .arg(&exe)
        .output()
        .expect("readelf");
    let text = String::from_utf8_lossy(&secs.stdout);
    for want in [".debug_info", ".debug_line", ".debug_str", ".debug_abbrev"] {
        assert!(text.contains(want), "missing {want}:\n{text}");
    }

    // The DWARF must actually resolve: addr2line on `answer` should name the
    // source file and a plausible line.
    let nm = Command::new("nm").arg(&exe).output().expect("nm");
    let addr = String::from_utf8_lossy(&nm.stdout)
        .lines()
        .find(|l| l.ends_with(" T answer"))
        .map(|l| l.split_whitespace().next().unwrap().to_string())
        .expect("answer in symtab");
    let a2l = Command::new("addr2line")
        .arg("-e")
        .arg(&exe)
        .arg(&addr)
        .output()
        .expect("addr2line");
    let loc = String::from_utf8_lossy(&a2l.stdout);
    assert!(loc.contains("dbg.c:3"), "addr2line resolved to: {loc}");
}

#[test]
fn strip_debug_keeps_symtab_drops_dwarf() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "dbg.c",
        r#"
void exit(int code) { __asm__ volatile("syscall" :: "a"(60), "D"(code)); __builtin_unreachable(); }
void _start(void) { exit(5); }
"#,
        &[
            "-ffreestanding",
            "-fno-pic",
            "-fno-asynchronous-unwind-tables",
            "-g",
        ],
    );
    let exe = t.link_ok(&["-S"]);
    assert_eq!(run(&exe).status.code(), Some(5));
    let secs = Command::new(readelf())
        .arg("-SW")
        .arg(&exe)
        .output()
        .expect("readelf");
    let text = String::from_utf8_lossy(&secs.stdout);
    assert!(!text.contains(".debug_info"), "-S must drop DWARF:\n{text}");
    assert!(text.contains(".symtab"), "-S must keep the symtab:\n{text}");
}

#[test]
fn debug_info_in_pie_binaries() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // Debug relocations (R_X86_64_32 between .debug_* sections) must not
    // trip the PIE absolute-relocation diagnostic or grow .rela.dyn — the
    // sections aren't loaded.
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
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
    let secs = Command::new(readelf())
        .arg("-SW")
        .arg(&exe)
        .output()
        .expect("readelf");
    assert!(String::from_utf8_lossy(&secs.stdout).contains(".debug_info"));
}

#[test]
fn unsupported_debug_relocation_is_rejected_during_output() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // Dynamic-shape discovery deliberately skips non-allocated relocations:
    // they cannot request GOT/import/dynamic state. The output applier is the
    // authoritative relocation validator, so an unsupported debug relocation
    // must still fail both the normal path and the optional pre-compression
    // assembly path rather than being silently copied as zero.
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
    .reloc 0, R_X86_64_SIZE64, _start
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

#[test]
fn compressed_debug_sections_are_decompressed() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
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
        &[
            "-ffreestanding",
            "-fno-pic",
            "-fno-asynchronous-unwind-tables",
            "-g",
            "-gz=zlib",
        ],
    );
    t.compile(
        "plain.c",
        r#"
extern void exit(int);
extern int compressed_fn(void);
void _start(void) { exit(compressed_fn() * 2); }
"#,
        &[
            "-ffreestanding",
            "-fno-pic",
            "-fno-asynchronous-unwind-tables",
            "-g",
        ],
    );
    let exe = t.link_ok(&[]);
    assert_eq!(run(&exe).status.code(), Some(42));

    // Output DWARF must be plain (no SHF_COMPRESSED 'C' flag) and resolvable.
    let secs = Command::new(readelf())
        .arg("-SW")
        .arg(&exe)
        .output()
        .expect("readelf");
    let text = String::from_utf8_lossy(&secs.stdout);
    let info_line = text
        .lines()
        .find(|l| l.contains(".debug_info"))
        .expect("no .debug_info");
    assert!(
        !info_line.contains(" C "),
        "output debug info still compressed: {info_line}"
    );

    let nm = Command::new("nm").arg(&exe).output().expect("nm");
    let addr = String::from_utf8_lossy(&nm.stdout)
        .lines()
        .find(|l| l.ends_with(" T compressed_fn"))
        .map(|l| l.split_whitespace().next().unwrap().to_string())
        .expect("compressed_fn in symtab");
    let a2l = Command::new("addr2line")
        .arg("-e")
        .arg(&exe)
        .arg(&addr)
        .output()
        .expect("addr2line");
    let loc = String::from_utf8_lossy(&a2l.stdout);
    assert!(loc.contains("cz.c:3"), "addr2line resolved to: {loc}");
}

#[test]
fn tlsdesc_relaxed_to_local_exec() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // -mtls-dialect=gnu2: lea x@tlsdesc(%rip),%rax; call *(%rax). With every
    // thread-local defined in the link, both relocations relax to LE — no
    // descriptor, no GOT, no runtime helper.
    let mut t = TestDir::new();
    t.compile(
        "main.c",
        &format!(
            r#"{TLS_SETUP}
extern int get_tls(void);
extern void bump_tls(int);
void _start(void) {{
    setup_tls();
    if (get_tls() != 30) exit(1);
    bump_tls(12);
    exit(get_tls());  /* 42 */
}}
__thread int desc_var = 30;
"#
        ),
        PLAIN,
    );
    t.compile(
        "accessor.c",
        r#"
extern __thread int desc_var;
int get_tls(void) { return desc_var; }
void bump_tls(int d) { desc_var += d; }
"#,
        &["-ffreestanding", "-fpic", "-mtls-dialect=gnu2"],
    );
    let exe = t.link_ok(&[]);
    assert_eq!(run(&exe).status.code(), Some(42));
}

#[test]
fn tlsdesc_import_relaxed_to_initial_exec() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // TLSDESC against a __thread variable from a shared library must relax
    // to initial-exec: a GOT slot the loader fills via TPOFF64.
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    let t = TestDir::new();
    let libsrc = t.path("tlslib.c");
    std::fs::write(&libsrc, "__thread int lib_tls = 40;\n").unwrap();
    let so = t.path("libtls.so");
    let out = Command::new("gcc")
        .args(["-shared", "-fpic", "-o"])
        .arg(&so)
        .arg(&libsrc)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let mainsrc = t.path("main.c");
    std::fs::write(
        &mainsrc,
        r#"
extern __thread int lib_tls;
int main(void) {
    lib_tls += 2;
    return lib_tls;   /* 42 */
}
"#,
    )
    .unwrap();
    let dir = t.dir.path().to_str().unwrap().to_string();
    let bdir = bald_as_ld(&t);
    let exe = t.path("m.out");
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-mtls-dialect=gnu2", "-o"])
        .arg(&exe)
        .arg(&mainsrc)
        .args(["-L", &dir, "-ltls"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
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
