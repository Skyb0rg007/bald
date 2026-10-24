//! F168: independently changing folded targets and compression must compose.
#![cfg(not(windows))]
use bald_test_support_incremental::{checked, compile, fixture, fresh_equal, link};
use std::process::Command;

#[test]
fn folded_archived_targets_and_compressed_debug_compose_across_edits() {
    if !bald_test_support_elf::elf_harness::x86_64_host() {
        return;
    }
    for threads in ["--threads=1", "--threads=4"] {
        for compressed in [
            "--compress-debug-sections=zlib",
            "--compress-debug-sections=zstd",
        ] {
            let temp = fixture();
            let dir = temp.path();
            compile(
                dir,
                "x86_64-linux-gnu",
                "start",
                ".text\n.globl _start\n_start: call foo; mov %eax,%r12d; call bar; add %r12d,%eax; mov %eax,%edi; mov $60,%eax; syscall\n.section .rodata.str1.1,\"aMS\",@progbits,1\n.asciz \"shared suffix\"\n",
                false,
            );
            let args = [
                "--no-fork",
                threads,
                "--incremental",
                "--stats",
                "--icf=all",
                compressed,
                "start.o",
                "libcode.a",
            ];
            for (step, value) in [42, 43, 42, 44, 42].into_iter().enumerate() {
                compile(
                    dir,
                    "x86_64-linux-gnu",
                    "code",
                    &format!(
                        ".section .text.foo,\"axG\",@progbits,foo,comdat\n.globl foo\nfoo: mov $42,%eax; ret\n.section .text.bar,\"axG\",@progbits,bar,comdat\n.globl bar\nbar: mov ${value},%eax; ret\n.section .rodata.str1.1,\"aMS\",@progbits,1\n.asciz \"suffix\"\n.section .debug_blob,\"\",@progbits\n.quad foo,bar\n.space 2097152,7\n.byte {}\n",
                        step / 3
                    ),
                    false,
                );
                checked(Command::new("llvm-ar").current_dir(dir).args([
                    "rcs",
                    "libcode.a",
                    "code.o",
                ]));
                let log = link(dir, &args, false);
                fresh_equal(dir, &args);
                assert_eq!(
                    Command::new(dir.join("out")).status().unwrap().code(),
                    Some(42 + value)
                );
                if step > 0 {
                    assert!(
                        bald_test_support_incremental::hits(&log, "compression") > 0,
                        "{log}"
                    );
                }
                assert!(link(dir, &args, false).contains("null-link:"));
            }
        }
    }
}
