#![cfg(target_os = "linux")]
//! LLD reads each `--symbol-ordering-file` name once, warns about a repeat
//! only under `--warn-symbol-ordering` (the default), and calls a local in
//! a discarded section discarded. bald warned about repeats even under
//! `--no-warn-symbol-ordering` (failing a `--fatal-warnings` link LLD
//! accepts), warned twice for a repeated discarded name, and reported a
//! discarded local as "no such symbol".
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};
use std::process::Command;

#[test]
fn symbol_ordering_names_are_read_once_and_classified() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "a.s",
        ".globl _start, f1, f2\n.text\n_start: ret\n.section .text.f1,\"ax\"\nf1: ret\n\
         .section .text.f2,\"ax\"\nf2: ret\n.section .text.local,\"ax\"\nlocfn: ret\n",
        &[],
    );
    let order = t.path("ord");
    std::fs::write(&order, "f2\nf1\nf2\nlocfn\n").unwrap();
    let link = |extra: &[&str]| {
        let output = Command::new(bald_executable())
            .env("BALD_CACHE", "0")
            .arg("--personality=lld")
            .arg(&object)
            .arg(format!("--symbol-ordering-file={}", order.display()))
            .args(extra)
            .arg("-o")
            .arg(t.path("out"))
            .output()
            .unwrap();
        (output.status.success(), String::from_utf8_lossy(&output.stderr).into_owned())
    };
    let (ok, stderr) = link(&["--no-warn-symbol-ordering", "--fatal-warnings"]);
    assert!(ok && stderr.is_empty(), "{stderr}");
    let (ok, stderr) = link(&["--gc-sections"]);
    assert!(ok, "{stderr}");
    assert_eq!(stderr.matches("duplicate ordered symbol: f2").count(), 1, "{stderr}");
    assert_eq!(stderr.matches("unable to order discarded symbol: f2").count(), 1, "{stderr}");
    assert!(stderr.contains("a.o: unable to order discarded symbol: locfn"), "{stderr}");
    assert!(!stderr.contains("no such symbol"), "{stderr}");
}
