#![cfg(not(windows))]

//! ELF PIE and dynamic-runtime tests.

use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok, run};
use bald_test_support_base::elf_libc::{
    bald_as_ld, ctor_dtor_program, glibc_static_available, link_via_gcc,
};
use bald_test_support_dynamic::driver::with_bald;
use std::process::Command;

#[test]
fn dynamic_cxx_exceptions_shared_libstdcxx() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    let t = TestDir::new();
    let src = t.path("exc.cpp");
    std::fs::write(
        &src,
        r#"
#include <stdexcept>
#include <cstdio>
int main() {
    try { throw std::runtime_error("dyn"); }
    catch (const std::exception &e) { puts(e.what()); return 21; }
    return 1;
}
"#,
    )
    .unwrap();
    let exe = t.path("exc.out");
    output_ok(
        with_bald("g++", &t)
            .args(["-no-pie", "-o"])
            .arg(&exe)
            .arg(&src),
        "g++",
    );
    let res = run(&exe);
    assert_eq!(String::from_utf8_lossy(&res.stdout), "dyn\n");
    assert_eq!(res.status.code(), Some(21));
}

#[test]
fn pie_default_gcc_link_and_aslr() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // A default gcc link is an ET_DYN PIE whose addresses vary under ASLR.
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    let t = TestDir::new();
    let src = t.path("aslr.c");
    std::fs::write(
        &src,
        r#"
#include <stdio.h>
int global_var = 42;
int main(void) { printf("%p %d\n", (void *)&global_var, global_var); return 7; }
"#,
    )
    .unwrap();
    let exe = t.path("aslr.out");
    output_ok(with_bald("gcc", &t).arg("-o").arg(&exe).arg(&src), "gcc");

    // ET_DYN (type 3).
    let bytes = std::fs::read(&exe).unwrap();
    assert_eq!(u16::from_le_bytes([bytes[16], bytes[17]]), 3, "not ET_DYN");

    let r1 = run(&exe);
    let r2 = run(&exe);
    assert_eq!(r1.status.code(), Some(7));
    assert_eq!(r2.status.code(), Some(7));
    let a1 = String::from_utf8_lossy(&r1.stdout);
    let a2 = String::from_utf8_lossy(&r2.stdout);
    assert!(a1.ends_with(" 42\n"), "global value wrong: {a1}");
    assert_ne!(
        a1, a2,
        "address identical across runs — ASLR/relocation broken"
    );
}

#[test]
fn pie_cxx_exceptions_and_data() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    let t = TestDir::new();
    let src = t.path("p.cpp");
    std::fs::write(
        &src,
        r#"
#include <stdexcept>
#include <cstdio>
static const char *table[] = {"a", "b", "caught"};   /* pointers need RELATIVE */
int main() {
    try { throw std::runtime_error(table[2]); }
    catch (const std::exception &e) { printf("%s\n", e.what()); return 24; }
    return 1;
}
"#,
    )
    .unwrap();
    let exe = t.path("p.out");
    output_ok(with_bald("g++", &t).arg("-o").arg(&exe).arg(&src), "g++");
    let res = run(&exe);
    assert_eq!(String::from_utf8_lossy(&res.stdout), "caught\n");
    assert_eq!(res.status.code(), Some(24));
}

#[test]
fn pie_rust_program() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    if !glibc_static_available() || Command::new("rustc").arg("--version").output().is_err() {
        eprintln!("skipping: glibc or rustc not available");
        return;
    }
    let t = TestDir::new();
    let src = t.path("hi.rs");
    std::fs::write(
        &src,
        r#"
fn main() {
    let v: Vec<String> = (1..=3).map(|i| format!("r{i}")).collect();
    println!("{}", v.join("-"));
    let r = std::panic::catch_unwind(|| panic!("boom"));
    std::process::exit(if r.is_err() { 19 } else { 1 });
}
"#,
    )
    .unwrap();
    let exe = t.path("hi.out");
    let bdir = bald_as_ld(&t);
    output_ok(
        Command::new("rustc")
            .arg("-C")
            .arg(format!("link-arg=-B{}", bdir.display()))
            .arg("-o")
            .arg(&exe)
            .arg(&src),
        "rustc",
    );
    let res = run(&exe);
    assert_eq!(String::from_utf8_lossy(&res.stdout), "r1-r2-r3\n");
    assert_eq!(res.status.code(), Some(19));
}

#[test]
fn constructors_run_in_dynamic_executable() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // The dynamic loader runs constructors from DT_INIT_ARRAY.
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    let t = TestDir::new();
    let exe = link_via_gcc(&t, "cd.c", ctor_dtor_program(), &["-no-pie"]);
    let res = run(&exe);
    assert_eq!(String::from_utf8_lossy(&res.stdout), "state=55\n");
    assert_eq!(String::from_utf8_lossy(&res.stderr), "dtor ran\n");
    assert_eq!(res.status.code(), Some(0));
}

#[test]
fn constructors_run_in_pie() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // In a PIE the .init_array pointers also need R_X86_64_RELATIVE.
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    let t = TestDir::new();
    let exe = link_via_gcc(&t, "cd.c", ctor_dtor_program(), &[]);
    let res = run(&exe);
    assert_eq!(String::from_utf8_lossy(&res.stdout), "state=55\n");
    assert_eq!(String::from_utf8_lossy(&res.stderr), "dtor ran\n");
    assert_eq!(res.status.code(), Some(0));
}

#[test]
fn cxx_static_initializer_runs_pie() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // The everyday case: a C++ global object whose constructor has a side
    // effect, linked as a default PIE.
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    let t = TestDir::new();
    let src = t.path("g.cpp");
    std::fs::write(
        &src,
        r#"
#include <cstdio>
struct G { int v; G() { v = 88; } ~G() { fputs("gone\n", stderr); } };
static G g;
int main() { printf("v=%d\n", g.v); return g.v == 88 ? 0 : 1; }
"#,
    )
    .unwrap();
    let exe = t.path("g.out");
    output_ok(with_bald("g++", &t).arg("-o").arg(&exe).arg(&src), "g++");
    let res = run(&exe);
    assert_eq!(String::from_utf8_lossy(&res.stdout), "v=88\n");
    assert_eq!(res.status.code(), Some(0));
}

/// A section aligned beyond the page keeps its alignment at run time: its
/// PT_LOAD's p_align says so, as in lld, and the segment's file offset is
/// congruent to its address modulo it (which `-z noseparate-code`, sharing
/// file pages between segments, would otherwise break).
#[test]
fn over_page_aligned_data_stays_aligned_in_pie_and_shared_library() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    let t = TestDir::new();
    let lib = t.path("big.c");
    std::fs::write(
        &lib,
        "_Alignas(1 << 20) char big[16] = {1};\n\
         long misalign(void) { return (long)big & ((1 << 20) - 1); }\n",
    )
    .unwrap();
    let main = t.path("main.c");
    std::fs::write(
        &main,
        "long misalign(void);\nint main(void) { return misalign() != 0; }\n",
    )
    .unwrap();
    let load_aligns = |image: &std::path::Path| -> Vec<String> {
        let out = Command::new("readelf")
            .arg("-lW")
            .arg(image)
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter(|line| line.trim_start().starts_with("LOAD"))
            .map(|line| line.split_whitespace().last().unwrap().to_string())
            .collect()
    };
    for (name, extra) in [
        ("pie", &[][..]),
        ("pie-shared-pages", &["-Wl,-z,noseparate-code"][..]),
    ] {
        let exe = t.path(name);
        output_ok(
            with_bald("gcc", &t)
                .args(["-O1", "-fPIE", "-pie", "-o"])
                .arg(&exe)
                .args([&main, &lib])
                .args(extra),
            "link",
        );
        assert!(load_aligns(&exe).iter().any(|align| align == "0x100000"));
        for _ in 0..4 {
            assert!(run(&exe).status.success(), "{name}: `big` is misaligned");
        }
    }
    let so = t.path("libbig.so");
    output_ok(
        with_bald("gcc", &t)
            .args(["-O1", "-fPIC", "-shared", "-o"])
            .arg(&so)
            .arg(&lib),
        "link",
    );
    assert!(load_aligns(&so).iter().any(|align| align == "0x100000"));
    let user = t.path("user");
    output_ok(
        with_bald("gcc", &t)
            .arg("-o")
            .arg(&user)
            .arg(&main)
            .arg(&so)
            .arg(format!("-Wl,-rpath,{}", t.dir.path().display())),
        "link",
    );
    for _ in 0..4 {
        assert!(run(&user).status.success(), "shared: `big` is misaligned");
    }
}
