#![cfg(target_os = "linux")]
//! GNU ld keeps an --as-needed library only if something read before it
//! refers to it. A TLS `x` in such a library ahead of every reference is
//! no provider, so a later library's plain `x` binds without a TLS
//! mismatch. bald reported the mismatch against the dropped library.
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use std::process::Command;

#[test]
fn a_dropped_as_needed_tls_definition_is_no_mismatch() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    for (source, name, text) in [("t.c", "libt.so", "__thread int x = 3;\n"), ("w.c", "libw.so", "int x = 21;\n")] {
        let object = t.obj(source, text, &["-fPIC"]);
        output_ok(
            Command::new(bald_executable())
                .args(["--personality=gnu", "-shared", "-soname", name, "-o"])
                .arg(t.path(name))
                .arg(&object),
            "bald -shared",
        );
    }
    let main = t.obj("m.s", ".text\n.globl _start\n_start:\n  mov x(%rip), %edi\n  mov $60, %eax\n  syscall\n", &[]);
    let run = |order: &[&str]| {
        Command::new(bald_executable())
            .env("BALD_CACHE", "0")
            .current_dir(t.dir.path())
            .args([
                "--personality=gnu",
                "-dynamic-linker",
                "/lib64/ld-linux-x86-64.so.2",
                "-L.",
                "--as-needed",
                "-o",
                "out",
            ])
            .args(order.iter().map(|arg| if *arg == "m.o" { main.to_str().unwrap() } else { arg }))
            .output()
            .unwrap()
    };
    let output = run(&["-lt", "m.o", "-lw"]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let status = Command::new(t.path("out")).env("LD_LIBRARY_PATH", t.dir.path()).status().unwrap();
    assert_eq!(status.code(), Some(21));
    assert!(!run(&["m.o", "-lt", "-lw"]).status.success(), "a needed TLS provider still mismatches");
}
