#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
//! LLD folds identical sections whatever they are named, but `.init`,
//! `.fini` and C identifiers, and under `--icf=safe` folds read-only data
//! no address-significance table names. bald's LLD personality took GNU's
//! name gates: only `.text*` code, and data only under `--icf=all`.
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};
use bald_test_support_base::elf_tools::{available, clang_object};
use std::process::Command;

#[test]
fn lld_icf_folds_sections_by_content_not_name() {
    if !elf_x86_64_host() || !available("clang") {
        eprintln!("skipping: Linux x86-64 and clang required");
        return;
    }
    let t = TestDir::new();
    let object = clang_object(
        &t.path("a.s"),
        ".globl _start\n.text\n_start:\n  call fa\n  call fb\n  mov ra(%rip), %eax\n  mov rb(%rip), %eax\n\
         \x20 mov da(%rip), %eax\n  mov db(%rip), %eax\n  call ia\n  call ib\n  ret\n\
         .section .mycode,\"ax\",@progbits,unique,1\nfa: mov $1, %eax\n  ret\n\
         .section .mycode,\"ax\",@progbits,unique,2\nfb: mov $1, %eax\n  ret\n\
         .section .rodata.a,\"a\",@progbits\nra: .long 8\n\
         .section .rodata.b,\"a\",@progbits\nrb: .long 8\n\
         .section .myro,\"a\",@progbits,unique,3\nda: .long 7\n\
         .section .myro,\"a\",@progbits,unique,4\ndb: .long 7\n\
         .section ident,\"ax\",@progbits,unique,5\nia: mov $2, %eax\n  ret\n\
         .section ident,\"ax\",@progbits,unique,6\nib: mov $2, %eax\n  ret\n\
         .addrsig\n",
        &[],
    );
    for mode in ["all", "safe"] {
        let output = Command::new(bald_executable())
            .env("BALD_CACHE", "0")
            .args(["--personality=lld", &format!("--icf={mode}"), "--print-icf-sections", "-o"])
            .arg(t.path("out"))
            .arg(&object)
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        let report = String::from_utf8_lossy(&output.stdout);
        for removed in [".mycode", ".rodata.b", ".myro"] {
            assert!(
                report.contains(&format!("removing identical section {}:({removed})", object.display())),
                "{mode}:\n{report}"
            );
        }
        assert!(!report.contains("(ident)"), "{mode}: a C-identifier section stays unique:\n{report}");
    }
}
