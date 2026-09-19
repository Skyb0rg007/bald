#![cfg(not(windows))]

//! ELF PIE initializer, TLS, and symbol-versioning tests.

use bald_test_support_base::elf_core::*;
use bald_test_support_base::elf_libc::*;
use bald_test_support_base::elf_tools::readelf;
use bald_test_support_base::fs::make_file_link;
use std::{path::PathBuf, process::Command};

#[test]
fn init_array_ordered_by_priority_across_objects() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // Constructors with __attribute__((constructor(N))) land in input sections
    // named .init_array.<N>; the linker must order them by N ascending
    // (SORT_BY_INIT_PRIORITY), with the unprioritized .init_array last —
    // regardless of which object each came from. bald used to concatenate them
    // in input order, so a high-priority ctor in a later object ran too late.
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    let t = TestDir::new();
    let bdir = bald_as_ld(&t);
    // Object A holds priorities 101 and 200; object B holds 150 and default.
    // Input order (A then B) differs from priority order, exposing the bug.
    std::fs::write(
        t.path("a.c"),
        r#"
#include <stdio.h>
__attribute__((constructor(101))) static void a1(void){ puts("101"); }
__attribute__((constructor(200))) static void a2(void){ puts("200"); }
"#,
    )
    .unwrap();
    std::fs::write(
        t.path("b.c"),
        r#"
#include <stdio.h>
__attribute__((constructor(150))) static void b1(void){ puts("150"); }
__attribute__((constructor))      static void b2(void){ puts("default"); }
int main(void){ puts("main"); return 0; }
"#,
    )
    .unwrap();
    let obj = |n: &str| -> PathBuf {
        let o = t.path(n).with_extension("o");
        assert!(
            Command::new("gcc")
                .args(["-O2", "-c"])
                .arg(t.path(n))
                .arg("-o")
                .arg(&o)
                .output()
                .unwrap()
                .status
                .success()
        );
        o
    };
    let (ao, bo) = (obj("a.c"), obj("b.c"));
    let exe = t.path("ctor.out");
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-no-pie", "-o"])
        .arg(&exe)
        .arg(&ao)
        .arg(&bo)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let res = run(&exe);
    assert_eq!(
        String::from_utf8_lossy(&res.stdout),
        "101\n150\n200\ndefault\nmain\n",
        "constructors ran out of priority order"
    );
}

#[test]
fn symver_defines_and_binds_multiple_versions() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // A library that exports two versions of one symbol via `.symver`
    // (foo@LIBX_1.0 non-default, foo@@LIBX_2.0 default). bald must export both
    // under the base name "foo" with the right .gnu.version indices (the
    // non-default one HIDDEN), a client with no explicit version must bind to
    // the default (v2), and a client requesting foo@LIBX_1.0 must reach v1.
    // Regression: bald used to silently drop every .symver symbol, producing a
    // library whose "foo" was simply absent.
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    let t = TestDir::new();
    let bdir = bald_as_ld(&t);
    std::fs::write(
        t.path("lib.c"),
        r#"
int foo_v1(void){ return 1; }
int foo_v2(void){ return 2; }
__asm__(".symver foo_v1,foo@LIBX_1.0");
__asm__(".symver foo_v2,foo@@LIBX_2.0");
int bar(void){ return 42; }
"#,
    )
    .unwrap();
    std::fs::write(
        t.path("lib.map"),
        "LIBX_1.0 { global: foo; bar; local: *; };\nLIBX_2.0 { global: foo; } LIBX_1.0;\n",
    )
    .unwrap();
    let so = t.path("libx.so.1");
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-O2", "-fpic", "-shared", "-o"])
        .arg(&so)
        .arg(t.path("lib.c"))
        .arg(format!(
            "-Wl,--version-script,{}",
            t.path("lib.map").display()
        ))
        .args(["-Wl,-soname,libx.so.1"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "versioned .so link failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    make_file_link(&so, t.path("libx.so")).unwrap();

    // Both versioned entries must be exported, plus bar. readelf renders them
    // as foo@LIBX_1.0 (non-default) and foo@@LIBX_2.0 (default).
    let dv = Command::new(readelf())
        .args(["--dyn-syms", "-W"])
        .arg(&so)
        .output()
        .unwrap();
    let ds = String::from_utf8_lossy(&dv.stdout);
    assert!(
        ds.contains("foo@LIBX_1.0"),
        "missing non-default foo@LIBX_1.0:\n{ds}"
    );
    assert!(
        ds.contains("foo@@LIBX_2.0"),
        "missing default foo@@LIBX_2.0:\n{ds}"
    );
    assert!(ds.contains("bar@@LIBX_1.0"), "missing bar@@LIBX_1.0:\n{ds}");
    // readelf -V must parse cleanly (well-formed verdef + versym).
    let vv = Command::new(readelf()).arg("-V").arg(&so).output().unwrap();
    assert!(
        !String::from_utf8_lossy(&vv.stdout)
            .to_lowercase()
            .contains("error"),
        "readelf -V errors:\n{}",
        String::from_utf8_lossy(&vv.stdout)
    );

    let ld = t.path("").display().to_string();
    let link_run = |cname: &str, csrc: &str, expect: i32| {
        std::fs::write(t.path(cname), csrc).unwrap();
        let exe = t.path(&format!("{cname}.out"));
        let o = Command::new("gcc")
            .arg(format!("-B{}", bdir.display()))
            .args(["-O2", "-o"])
            .arg(&exe)
            .arg(t.path(cname))
            .args(["-L", &ld, "-lx"])
            .arg(format!("-Wl,-rpath,{ld}"))
            .output()
            .unwrap();
        assert!(
            o.status.success(),
            "{cname} link failed:\n{}",
            String::from_utf8_lossy(&o.stderr)
        );
        assert_eq!(run(&exe).status.code(), Some(expect), "{cname} wrong exit");
    };
    // Unversioned reference binds to the default (v2 -> 2).
    link_run(
        "dflt.c",
        "extern int foo(void),bar(void);\nint main(void){return foo()+bar();}\n",
        44,
    );
    // Explicit request for the old version reaches v1 -> 1.
    link_run(
        "old.c",
        "extern int foo_old(void);\n__asm__(\".symver foo_old,foo@LIBX_1.0\");\nint main(void){return foo_old();}\n",
        1,
    );
}

#[test]
fn imported_tls_from_shared_library() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // A __thread variable defined in a shared library, accessed from the
    // executable: initial-exec via a GOT slot filled by a TPOFF64 dynamic
    // relocation. Cross-module writes must be visible and the address must
    // agree on both sides. Previously rejected outright.
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    let t = TestDir::new();
    let libsrc = t.path("tlslib.c");
    std::fs::write(
        &libsrc,
        r#"
__thread int lib_tls = 100;
int bump_lib_tls(int d) { lib_tls += d; return lib_tls; }
int *lib_tls_addr(void) { return &lib_tls; }
"#,
    )
    .unwrap();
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
#include <stdio.h>
extern __thread int lib_tls;
extern int bump_lib_tls(int);
extern int *lib_tls_addr(void);
int main(void) {
    if (lib_tls != 100) return 1;              /* loader-initialized */
    lib_tls = 5;
    if (bump_lib_tls(3) != 8) return 2;        /* the DSO sees our write */
    if (&lib_tls != lib_tls_addr()) return 3;  /* one address both sides */
    printf("imported TLS = %d\n", lib_tls);
    return lib_tls;                            /* 8 */
}
"#,
    )
    .unwrap();
    let dir = t.dir.path().to_str().unwrap().to_string();
    let bdir = bald_as_ld(&t);
    for extra in [&["-no-pie"][..], &[][..]] {
        let exe = t.path("m.out");
        let mut cmd = Command::new("gcc");
        cmd.arg(format!("-B{}", bdir.display()));
        cmd.args(extra).arg("-o").arg(&exe).arg(&mainsrc);
        cmd.args(["-L", &dir, "-ltls"]);
        let out = cmd.output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let res = Command::new(&exe)
            .env("LD_LIBRARY_PATH", &dir)
            .output()
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&res.stdout), "imported TLS = 8\n");
        assert_eq!(res.status.code(), Some(8), "extra={extra:?}");
    }
}
