//! Early refusals must leave the selected-binding route available to CET proofs.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use bald_test_support_incremental::{checked, compile_asm};
use std::process::Command;

#[test]
fn deferred_scalar_routes_require_the_invocations_binding_proof() {
    const IBT: &str = ".section .note.gnu.property,\"a\"\n.p2align 3\n.long 4,16,5\n.asciz \"GNU\"\n.long 0xc0000002,4,3\n.p2align 3\n";
    for rewrite in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        compile_asm(
            dir,
            "x86_64-linux-gnu",
            "entry",
            &format!(
                ".text\n.globl entry\n.type entry,@function\nentry: endbr64\ncall *pointer(%rip)\nmov %eax,%edi\nmov $60,%eax\nsyscall\n{IBT}"
            ),
        );
        compile_asm(
            dir,
            "x86_64-linux-gnu",
            "targets",
            &format!(
                ".text\n.globl first,second\n.hidden first,second\n.type first,@function\n.type second,@function\nfirst: endbr64\nmov $11,%eax\nret\nsecond: endbr64\nmov $19,%eax\nret\n{IBT}"
            ),
        );
        let link = |cold| {
            let mut command = Command::new(env!("CARGO_BIN_EXE_bald"));
            command.current_dir(dir).env("BALD_CACHE", if cold { "0" } else { "cache" });
            if rewrite {
                command.args(["-z", "rewrite-endbr"]);
            }
            checked(command.args([
                "--no-fork",
                "--threads=1",
                "--incremental",
                "--stats",
                "--build-id=none",
                "-e",
                "entry",
                "entry.o",
                "targets.o",
                "pointer.o",
                "-o",
                if cold { "fresh" } else { "out" },
            ]))
        };
        for (step, target, exit) in [(0, "first", 11), (1, "second", 19), (2, "first", 11)] {
            compile_asm(
                dir,
                "x86_64-linux-gnu",
                "pointer",
                &format!(
                    ".globl first,second\n.data\n.globl pointer\npointer: .quad {target}\n.fill 32,1,0\n.fill 4096,1,7\n{IBT}"
                ),
            );
            let log = link(false);
            if step != 0 {
                if rewrite {
                    assert!(log.contains("patch-link"), "{log}");
                } else {
                    assert!(
                        log.contains("fast relink declined: proof: changed inputs are not safely patchable"),
                        "{log}"
                    );
                    assert!(!log.contains("patch-link"), "{log}");
                }
            }
            assert_eq!(Command::new(dir.join("out")).status().unwrap().code(), Some(exit));
            let bytes = std::fs::read(dir.join("out")).unwrap();
            link(true);
            assert_eq!(bytes, std::fs::read(dir.join("fresh")).unwrap());
            assert!(link(false).contains("null-link"));
        }
    }
}
