#![cfg(not(windows))]

//! ELF PIE and dynamic-runtime tests.

use bald_test_support_base::elf_core::*;
use bald_test_support_base::elf_libc::*;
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
    let bdir = bald_as_ld(&t);
    let out = Command::new("g++")
        .arg(format!("-B{}", bdir.display()))
        .args(["-no-pie", "-o"])
        .arg(&exe)
        .arg(&src)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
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
    // Plain `gcc hello.c` — no flags — produces a PIE by default on modern
    // distros. bald must emit ET_DYN with R_X86_64_RELATIVE relocations so
    // the loader slides the image, and the address must actually vary run to
    // run (ASLR proves the relocations applied at a non-zero base).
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
    let bdir = bald_as_ld(&t);
    let out = Command::new("g++")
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
    let out = Command::new("rustc")
        .arg("-C")
        .arg(format!("link-arg=-B{}", bdir.display()))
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
    let res = Command::new(&exe).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&res.stdout), "r1-r2-r3\n");
    assert_eq!(res.status.code(), Some(19));
}

#[test]
fn constructors_run_in_dynamic_executable() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // DT_INIT_ARRAY: the dynamic loader must run constructors. Regression
    // guard — this was silently broken (ctor never fired) before DT_INIT/
    // DT_INIT_ARRAY were emitted.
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
    // Same, but PIE — the .init_array pointers additionally require
    // R_X86_64_RELATIVE relocations, and the GOTPCREL-relaxation guard for
    // undefined-weak __gmon_start__ in crt's _init must hold.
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
    let bdir = bald_as_ld(&t);
    let out = Command::new("g++")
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
    let res = run(&exe);
    assert_eq!(String::from_utf8_lossy(&res.stdout), "v=88\n");
    assert_eq!(res.status.code(), Some(0));
}
