#![cfg(not(windows))]

//! ELF basic `--as-needed` tests.

use bald_test_support_base::elf_core::*;
use bald_test_support_base::elf_libc::*;
use bald_test_support_base::elf_tools::readelf;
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

    // -z execstack forces an executable stack.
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
    // Build a shared library the program will not reference.
    let libsrc = t.path("u.c");
    std::fs::write(&libsrc, "int unused_export(void){return 7;}\n").unwrap();
    let so = t.path("libunused.so");
    assert!(
        Command::new("gcc")
            .args(["-shared", "-fpic", "-o"])
            .arg(&so)
            .arg(&libsrc)
            .output()
            .unwrap()
            .status
            .success()
    );
    let dir = t.dir.path().to_str().unwrap().to_string();
    let bdir = bald_as_ld(&t);
    let src = t.path("m.c");
    std::fs::write(&src, "int main(void){return 0;}").unwrap();

    let needed = |flag: &str| -> bool {
        let exe = t.path("m.out");
        let out = Command::new("gcc")
            .arg(format!("-B{}", bdir.display()))
            .arg(format!("-Wl,{flag}"))
            .arg("-o")
            .arg(&exe)
            .arg(&src)
            .args(["-L", &dir, "-lunused"])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let d = Command::new(readelf())
            .arg("-d")
            .arg(&exe)
            .output()
            .unwrap();
        String::from_utf8_lossy(&d.stdout).contains("libunused")
    };
    assert!(
        !needed("--as-needed"),
        "unused DSO should be dropped under --as-needed"
    );
    assert!(
        needed("--no-as-needed"),
        "DSO should be kept under --no-as-needed"
    );

    // AS_NEEDED inside an implicit input script is positional too. The outer
    // command deliberately says --no-as-needed, so only the script's scoped
    // directive can drop this DSO. Quote the path to cover the input-script
    // lexer at the same time.
    let script = t.path("unused.ld");
    std::fs::write(&script, "GROUP(AS_NEEDED(\"libunused.so\"))\n").unwrap();
    let scripted = t.path("scripted.out");
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-Wl,--no-as-needed", "-o"])
        .arg(&scripted)
        .arg(&src)
        .arg(&script)
        .args(["-L", &dir])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let d = Command::new(readelf())
        .arg("-d")
        .arg(&scripted)
        .output()
        .unwrap();
    assert!(
        !String::from_utf8_lossy(&d.stdout).contains("libunused"),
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
        let out = Command::new("gcc")
            .args(["-shared", "-fpic", "-Wl,-soname"])
            .arg(format!("lib{name}.so"))
            .args(["-o"])
            .arg(&so)
            .arg(&src)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "building lib{name}.so failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        so
    };

    // libconsumer is retained unconditionally. Its strong undefined import
    // must then retain the later librequired under --as-needed. The program's
    // weak reference to libweak's export must not retain that library.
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
    let bdir = bald_as_ld(&t);
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .arg("-o")
        .arg(&exe)
        .arg(&main)
        .arg("-Wl,--no-as-needed")
        .arg(&consumer)
        .arg("-Wl,--as-needed")
        .arg(&required)
        .arg(&weak)
        .arg("-Wl,-rpath,$ORIGIN")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let dynamic = Command::new(readelf())
        .args(["-dW"])
        .arg(&exe)
        .output()
        .unwrap();
    let dynamic = String::from_utf8_lossy(&dynamic.stdout);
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
