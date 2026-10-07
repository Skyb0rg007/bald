#![cfg(not(windows))]

//! ELF basic `--as-needed` tests.

use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok, run};
use bald_test_support_base::elf_libc::{glibc_static_available, gnu_stack_flags, link_via_gcc};
use bald_test_support_base::elf_tools::readelf_stdout;
use bald_test_support_dynamic::driver::with_bald;
use std::process::Command;

#[test]
fn stack_non_executable_by_default() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    let t = TestDir::new();
    let exe = link_via_gcc(&t, "s.c", "int main(void){return 0;}", &[]);
    assert_eq!(
        gnu_stack_flags(&exe),
        "RW",
        "default stack should be non-exec"
    );
    assert_eq!(run(&exe).status.code(), Some(0));

    let t2 = TestDir::new();
    let exe2 = link_via_gcc(
        &t2,
        "s.c",
        "int main(void){return 0;}",
        &["-Wl,-z,execstack"],
    );
    assert_eq!(gnu_stack_flags(&exe2), "RWE", "-z execstack should be exec");
}

#[test]
fn as_needed_drops_unused_dso() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    let t = TestDir::new();
    let libsrc = t.path("u.c");
    std::fs::write(&libsrc, "int unused_export(void){return 7;}\n").unwrap();
    let so = t.path("libunused.so");
    output_ok(
        Command::new("gcc")
            .args(["-shared", "-fpic", "-o"])
            .arg(&so)
            .arg(&libsrc),
        "gcc",
    );
    let dir = t.dir.path().to_str().unwrap().to_string();
    let src = t.path("m.c");
    std::fs::write(&src, "int main(void){return 0;}").unwrap();

    let needed = |flag: &str| -> bool {
        let exe = t.path("m.out");
        output_ok(
            with_bald("gcc", &t)
                .arg(format!("-Wl,{flag}"))
                .arg("-o")
                .arg(&exe)
                .arg(&src)
                .args(["-L", &dir, "-lunused"]),
            "gcc",
        );
        readelf_stdout(&["-d"], &exe).contains("libunused")
    };
    assert!(
        !needed("--as-needed"),
        "unused DSO should be dropped under --as-needed"
    );
    assert!(
        needed("--no-as-needed"),
        "DSO should be kept under --no-as-needed"
    );

    // An input script's AS_NEEDED (with a quoted path) overrides the
    // surrounding --no-as-needed.
    let script = t.path("unused.ld");
    std::fs::write(&script, "GROUP(AS_NEEDED(\"libunused.so\"))\n").unwrap();
    let scripted = t.path("scripted.out");
    output_ok(
        with_bald("gcc", &t)
            .args(["-Wl,--no-as-needed", "-o"])
            .arg(&scripted)
            .arg(&src)
            .arg(&script)
            .args(["-L", &dir]),
        "gcc",
    );
    let d = readelf_stdout(&["-d"], &scripted);
    assert!(
        !d.contains("libunused"),
        "script-scoped AS_NEEDED should drop the unused DSO"
    );
}

#[test]
fn as_needed_tracks_strong_dso_dependencies_but_not_weak_references() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    let t = TestDir::new();
    let build_dso = |name: &str, source: &str| {
        let src = t.path(&format!("{name}.c"));
        let so = t.path(&format!("lib{name}.so"));
        std::fs::write(&src, source).unwrap();
        output_ok(
            Command::new("gcc")
                .args(["-shared", "-fpic", "-Wl,-soname"])
                .arg(format!("lib{name}.so"))
                .arg("-o")
                .arg(&so)
                .arg(&src),
            &format!("building lib{name}.so"),
        );
        so
    };

    // A retained DSO's strong import keeps its --as-needed provider; the
    // executable's weak reference does not.
    let consumer = build_dso(
        "consumer",
        "extern int required(void); int need(void){ return required(); }\n",
    );
    let required = build_dso("required", "int required(void){ return 42; }\n");
    let weak = build_dso("weak", "int weak_target(void){ return 7; }\n");
    let main = t.path("needed-main.c");
    std::fs::write(
        &main,
        "extern int need(void);\n\
         extern int weak_target(void) __attribute__((weak));\n\
         int main(void){ return need()==42 && (!weak_target || weak_target()==7) ? 0 : 1; }\n",
    )
    .unwrap();
    let exe = t.path("needed.out");
    output_ok(
        with_bald("gcc", &t)
            .arg("-o")
            .arg(&exe)
            .arg(&main)
            .arg("-Wl,--no-as-needed")
            .arg(&consumer)
            .arg("-Wl,--as-needed")
            .arg(&required)
            .arg(&weak)
            .arg("-Wl,-rpath,$ORIGIN"),
        "gcc",
    );

    let dynamic = readelf_stdout(&["-dW"], &exe);
    assert!(
        dynamic.contains("libconsumer.so"),
        "consumer was not retained"
    );
    assert!(
        dynamic.contains("librequired.so"),
        "provider of retained DSO's strong import was dropped"
    );
    assert!(
        !dynamic.contains("libweak.so"),
        "weak executable reference incorrectly retained its provider"
    );
    assert_eq!(run(&exe).status.code(), Some(0));
}
