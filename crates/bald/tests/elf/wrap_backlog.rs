#![cfg(not(windows))]
use bald_test_support_base::{
    bald_executable,
    elf_core::{TestDir, elf_x86_64_host, output_ok},
    elf_tools::readelf_stdout,
};
use std::process::Command;
fn link(t: &TestDir, name: &str, args: &[&str], lld: bool) {
    let mut cmd = Command::new(bald_executable());
    // Personality is selected by argv[0].
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.arg0(if lld { "ld.lld" } else { "ld" });
    }
    output_ok(
        cmd.current_dir(t.dir.path()).args(args).arg("-o").arg(name),
        "wrap link",
    );
}
#[test]
fn partial_wrap_keeps_synthetic_undefined() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "m.s",
        ".text\n.globl xf,caller\nxf: ret\ncaller: call xf\nret\n",
        &[],
    );
    link(&t, "partial.o", &["-r", "--wrap=xf", "m.o"], true);
    let syms = readelf_stdout(&["-sW"], &t.path("partial.o"));
    assert!(
        syms.lines()
            .any(|l| l.contains("UND") && l.ends_with("__wrap_xf")),
        "{syms}"
    );
    let rels = readelf_stdout(&["-rW"], &t.path("partial.o"));
    assert!(rels.contains("__wrap_xf"), "{rels}");
}
#[test]
fn forced_wrapped_demand_keeps_as_needed_library() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("w.s", ".text\n.globl __wrap_xf\n__wrap_xf: ret\n", &[]);
    link(&t, "libw.so", &["-shared", "w.o"], false);
    t.compile("m.s", ".text\n.globl _start\n_start: call xf\nret\n", &[]);
    for lld in [false, true] {
        link(
            &t,
            "exe",
            &[
                "m.o",
                "--wrap=xf",
                "-u",
                "__wrap_xf",
                "--as-needed",
                "./libw.so",
            ],
            lld,
        );
        let dynamic = readelf_stdout(&["-dW"], &t.path("exe"));
        assert!(dynamic.contains("libw.so"), "{dynamic}");
    }
}
#[test]
fn gnu_shared_wrap_extracts_archive_provider() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("u.s", ".text\n.globl u\nu: call xf\nret\n", &[]);
    link(&t, "libu.so", &["-shared", "u.o"], false);
    t.compile("w.s", ".text\n.globl __wrap_xf\n__wrap_xf: ret\n", &[]);
    output_ok(
        Command::new("ar")
            .current_dir(t.dir.path())
            .args(["crs", "libw.a", "w.o"]),
        "archive",
    );
    t.compile("m.s", ".text\n.globl _start\n_start: call u\nret\n", &[]);
    link(
        &t,
        "exe",
        &["m.o", "./libu.so", "libw.a", "--wrap=xf"],
        false,
    );
    let syms = readelf_stdout(&["--dyn-syms", "-W"], &t.path("exe"));
    assert!(
        syms.lines()
            .any(|l| !l.contains("UND") && l.ends_with("__wrap_xf")),
        "{syms}"
    );
}
#[test]
fn versioned_object_exports_original_wrapped_definition() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("u.s", ".data\n.globl value\nvalue: .quad xf\n", &[]);
    link(&t, "libu.so", &["-shared", "u.o"], false);
    t.compile("m.s", ".data\n.globl xf,__wrap_xf\nxf: .quad 10\n__wrap_xf: .quad 20\n.globl unrelated\nunrelated: .quad 1\n.symver unrelated,unrelated@V1\n.text\n.globl _start\n_start: ret\n", &[]);
    link(&t, "exe", &["m.o", "./libu.so", "--wrap=xf"], true);
    let syms = readelf_stdout(&["--dyn-syms", "-W"], &t.path("exe"));
    assert!(
        syms.lines()
            .any(|l| !l.contains("UND") && l.ends_with(" xf")),
        "{syms}"
    );
}
