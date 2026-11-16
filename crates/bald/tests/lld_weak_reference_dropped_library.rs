#![cfg(target_os = "linux")]
//! LLD binds a weak reference once: when `--as-needed` then drops the
//! library it bound to, the reference stays undefined. bald's LLD
//! personality bound it again to a later library's `foo@@V1`, importing
//! `foo@V1` and adding a version need on that library.
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use bald_test_support_base::elf_tools::readelf_stdout;
use std::process::Command;

#[test]
fn a_weak_reference_to_a_dropped_library_stays_undefined() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let a = t.obj("a.c", "int foo(void) { return 1; }\n", &["-fPIC"]);
    let b = t.obj("b.c", "int foo(void) { return 2; }\n", &["-fPIC"]);
    let map = t.path("b.map");
    std::fs::write(&map, "V1 { global: foo; };\n").unwrap();
    for (object, name, extra) in [(&a, "liba.so", None), (&b, "libb.so", Some(&map))] {
        let mut command = Command::new(bald_executable());
        command.env("BALD_CACHE", "0").args(["--personality=gnu", "-shared", "-soname", name]);
        if let Some(map) = extra {
            command.arg(format!("--version-script={}", map.display()));
        }
        output_ok(command.arg(object).arg("-o").arg(t.path(name)), "bald -shared");
    }
    let main = t.obj("m.s", ".globl _start\n.weak foo\n_start:\n  call foo@PLT\n  ret\n", &[]);
    let exe = t.path("main");
    output_ok(
        Command::new(bald_executable())
            .env("BALD_CACHE", "0")
            .current_dir(t.dir.path())
            .args(["--personality=lld", "-pie", "-dynamic-linker", "/lib64/ld-linux-x86-64.so.2"])
            .arg(&main)
            .args(["-L.", "--as-needed", "-la", "--no-as-needed", "-lb", "-o"])
            .arg(&exe),
        "bald --personality=lld",
    );
    let symbols = readelf_stdout(&["--dyn-syms", "-W"], &exe);
    let foo = symbols.lines().find(|line| line.contains(" foo")).unwrap_or_else(|| panic!("{symbols}"));
    assert!(foo.ends_with(" foo") && foo.contains(" UND "), "{symbols}");
    let versions = readelf_stdout(&["-VW"], &exe);
    assert!(!versions.contains("Name: V1"), "{versions}");
}
