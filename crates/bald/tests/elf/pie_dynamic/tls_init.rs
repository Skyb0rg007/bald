#![cfg(not(windows))]

//! ELF PIE initializer, TLS, and symbol-versioning tests.

use bald_test_support_base::elf_core::{TestDir, output_ok, run};
use bald_test_support_base::elf_libc::glibc_static_available;
use bald_test_support_base::elf_tools::readelf_stdout;
use bald_test_support_base::fs::make_file_link;
use bald_test_support_dynamic::driver::{run_with_library_path, with_bald};
use std::{path::PathBuf, process::Command};

#[test]
fn retained_numbered_preinit_array_runs_before_main() {
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc not installed",
    ) {
        return;
    }
    let t = TestDir::new();
    std::fs::write(
        t.path("preinit.c"),
        "static int flag;\nstatic void before(void) { flag = 42; }\n\
         __attribute__((used,retain,section(\".preinit_array.01000\")))\n\
         static void (*const slot)(void) = before;\n\
         int main(void) { return flag != 42; }\n",
    )
    .unwrap();
    let exe = t.path("preinit");
    output_ok(
        with_bald("gcc", &t)
            .args([
                "-pie",
                "-ffunction-sections",
                "-fdata-sections",
                "-Wl,--gc-sections",
            ])
            .arg(t.path("preinit.c"))
            .arg("-o")
            .arg(&exe),
        "gcc/bald",
    );
    let dynamic = readelf_stdout(&["-dW"], &exe);
    assert!(dynamic.contains("(PREINIT_ARRAY)"));
    assert!(dynamic.contains("(PREINIT_ARRAYSZ)"));
    assert!(run(&exe).status.success());
}

#[test]
fn init_array_ordered_by_priority_across_objects() {
    // `.init_array.<N>` sections sort by priority across objects, with the
    // unprioritized `.init_array` last.
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc not installed",
    ) {
        return;
    }
    let t = TestDir::new();
    // Input order (a.c then b.c) differs from priority order.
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
        output_ok(
            Command::new("gcc")
                .args(["-O2", "-c"])
                .arg(t.path(n))
                .arg("-o")
                .arg(&o),
            "gcc",
        );
        o
    };
    let (ao, bo) = (obj("a.c"), obj("b.c"));
    let exe = t.path("ctor.out");
    output_ok(
        with_bald("gcc", &t)
            .args(["-no-pie", "-o"])
            .arg(&exe)
            .arg(&ao)
            .arg(&bo),
        "gcc",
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
    // A library exports foo@LIBX_1.0 and foo@@LIBX_2.0 from `.symver`; an
    // unversioned client binds v2 and an explicit foo@LIBX_1.0 binds v1.
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc not installed",
    ) {
        return;
    }
    let t = TestDir::new();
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
    output_ok(
        with_bald("gcc", &t)
            .args(["-O2", "-fpic", "-shared", "-o"])
            .arg(&so)
            .arg(t.path("lib.c"))
            .arg(format!(
                "-Wl,--version-script,{}",
                t.path("lib.map").display()
            ))
            .args(["-Wl,-soname,libx.so.1"]),
        "versioned .so link",
    );
    make_file_link(&so, t.path("libx.so")).unwrap();

    let ds = readelf_stdout(&["--dyn-syms", "-W"], &so);
    assert!(
        ds.contains("foo@LIBX_1.0"),
        "missing non-default foo@LIBX_1.0:\n{ds}"
    );
    assert!(
        ds.contains("foo@@LIBX_2.0"),
        "missing default foo@@LIBX_2.0:\n{ds}"
    );
    assert!(ds.contains("bar@@LIBX_1.0"), "missing bar@@LIBX_1.0:\n{ds}");
    let vv = readelf_stdout(&["-V"], &so);
    assert!(
        !vv.to_lowercase().contains("error"),
        "readelf -V errors:\n{vv}"
    );

    let ld = t.path("").display().to_string();
    let link_run = |cname: &str, csrc: &str, expect: i32| {
        std::fs::write(t.path(cname), csrc).unwrap();
        let exe = t.path(&format!("{cname}.out"));
        output_ok(
            with_bald("gcc", &t)
                .args(["-O2", "-o"])
                .arg(&exe)
                .arg(t.path(cname))
                .args(["-L", &ld, "-lx"])
                .arg(format!("-Wl,-rpath,{ld}")),
            &format!("{cname} link"),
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
    // The executable reaches a library's __thread variable through a
    // TPOFF64-filled GOT slot, sharing its writes and its address.
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc not installed",
    ) {
        return;
    }
    let t = TestDir::new();
    let libsrc = t.path("tlslib.c");
    std::fs::write(
        &libsrc,
        r"
__thread int lib_tls = 100;
int bump_lib_tls(int d) { lib_tls += d; return lib_tls; }
int *lib_tls_addr(void) { return &lib_tls; }
",
    )
    .unwrap();
    let so = t.path("libtls.so");
    output_ok(
        Command::new("gcc")
            .args(["-shared", "-fpic", "-o"])
            .arg(&so)
            .arg(&libsrc),
        "gcc",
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
    let dir = t.dir.path().to_str().unwrap();
    for extra in [&["-no-pie"][..], &[][..]] {
        let exe = t.path("m.out");
        output_ok(
            with_bald("gcc", &t)
                .args(extra)
                .arg("-o")
                .arg(&exe)
                .arg(&mainsrc)
                .args(["-L", dir, "-ltls"]),
            "gcc",
        );
        let res = run_with_library_path(&exe, dir);
        assert_eq!(String::from_utf8_lossy(&res.stdout), "imported TLS = 8\n");
        assert_eq!(res.status.code(), Some(8), "extra={extra:?}");
    }
}
