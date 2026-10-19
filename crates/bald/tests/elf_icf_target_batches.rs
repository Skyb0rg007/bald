//! Cached ICF identities must not depend on current target-buffer coordinates.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok, run};
use bald_test_support_base::elf_tools::{read_at_va, sym_addr};
use bald_test_support_incremental::cache;
use std::process::Command;

#[test]
fn target_batches_keep_exact_identity_when_worker_count_changes() {
    let mut t = TestDir::new();
    let mut source = String::from(
        r#"
.text
.globl _start
_start:
 call f0
 cmp $42,%eax
 jne .Lfail
 call f4095
 cmp $43,%eax
 jne .Lfail
 xor %edi,%edi
 jmp .Lexit
.Lfail: mov $1,%edi
.Lexit: mov $60,%eax
 syscall
.section .text.a,"ax",@progbits
a: mov $42,%eax
 ret
.section .text.b,"ax",@progbits
b: mov $43,%eax
 ret
"#,
    );
    for i in 0..4096 {
        let callee = if i % 2 == 0 { "a" } else { "b" };
        source.push_str(&format!(
            ".section .text.f{i},\"ax\",@progbits\n.globl f{i}\nf{i}:\n\
             .cfi_startproc\ncall {callee}\nret\n.cfi_endproc\n"
        ));
    }
    source.push_str(".data\n.globl probes\nprobes:\n");
    for i in 0..4096 {
        source.push_str(&format!(".quad f{i}\n"));
    }
    source.push_str(".section .note.GNU-stack,\"\",@progbits\n");
    let object = t.obj("batches.s", &source, &[]);
    let directory = object.parent().unwrap();
    let output = t.path("out");
    let mut golden = None;
    for (threads, cached) in [("1", true), ("4", true), ("4", false)] {
        if output.exists() {
            std::fs::remove_file(&output).unwrap();
        }
        let log = output_ok(
            Command::new(bald_executable())
                .args([
                    "--no-fork",
                    "--icf=all",
                    "--build-id=none",
                    "--stats",
                    "-e",
                    "_start",
                ])
                .arg(format!("--threads={threads}"))
                .env("BALD_CACHE", cache(directory, !cached))
                .arg(&object)
                .arg("-o")
                .arg(&output),
            "link ICF target batches",
        );
        if cached && threads == "4" {
            let log = String::from_utf8_lossy(&log.stderr);
            let reused = log
                .lines()
                .find(|line| line.contains("incremental icf-candidates: reused "))
                .unwrap();
            let count: usize = reused
                .split("reused ")
                .nth(1)
                .unwrap()
                .split_whitespace()
                .next()
                .unwrap()
                .parse()
                .unwrap();
            assert!(count >= 4096, "{log}");
        }
        assert_eq!(run(&output).status.code(), Some(0));
        let words = read_at_va(&output, sym_addr(&output, "probes"), 4096 * 8);
        let pointers: Vec<_> = words
            .as_chunks::<8>()
            .0
            .iter()
            .map(|word| u64::from_le_bytes(*word))
            .collect();
        assert_ne!(pointers[0], pointers[1]);
        for (index, &pointer) in pointers.iter().enumerate() {
            assert_eq!(pointer, pointers[index % 2], "candidate {index}");
        }
        let bytes = std::fs::read(&output).unwrap();
        match &golden {
            Some(golden) => assert_eq!(&bytes, golden),
            None => golden = Some(bytes),
        }
    }
}
