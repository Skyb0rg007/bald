//! GC may remove metadata between a merge prescan and final input packing.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use bald_test_support_incremental::{checked, compile_asm};
use std::process::Command;

#[test]
fn discarded_object_comments_do_not_shift_prescanned_merge_tables() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    compile_asm(
        dir,
        "x86_64-linux-gnu",
        "dead",
        ".section .rodata.dead,\"a\",@progbits\n.globl unused_table\nunused_table: .long 123\n.section .comment,\"MS\",@progbits,1\n.asciz \"unused compiler marker\"\n.section .note.GNU-stack,\"\",@progbits\n",
    );
    let entry = ".text\n.globl _start\n_start: movzbl message(%rip),%edi\nsub $71,%edi\nmov $60,%eax\nsyscall\n.section .rodata.live,\"aMS\",@progbits,1\nmessage: .asciz \"live\"\n.section .note.GNU-stack,\"\",@progbits\n";
    let mut padded = entry.to_owned();
    for index in 0..8192 {
        padded.push_str(&format!(
            ".section .padding{index},\"e\",@progbits\n.byte 0\n"
        ));
    }
    compile_asm(dir, "x86_64-linux-gnu", "small", entry);
    compile_asm(dir, "x86_64-linux-gnu", "large", &padded);
    for incremental in [false, true] {
        for threads in [1, 4] {
            let link = |cold: bool| {
                let mut cmd = Command::new(env!("CARGO_BIN_EXE_bald"));
                cmd.current_dir(dir)
                    .env("BALD_CACHE", if cold { "0" } else { "cache" })
                    .arg(format!("--threads={threads}"))
                    .args(["--no-fork", "--gc-sections", "--build-id=none", "--stats"]);
                if incremental {
                    cmd.arg("--incremental");
                }
                checked(cmd.args([
                    "input.o",
                    "dead.o",
                    "-o",
                    if cold { "fresh" } else { "out" },
                ]))
            };
            std::fs::copy(dir.join("small.o"), dir.join("input.o")).unwrap();
            link(true);
            let expected = std::fs::read(dir.join("fresh")).unwrap();
            std::fs::copy(dir.join("large.o"), dir.join("input.o")).unwrap();
            link(true);
            assert_eq!(expected, std::fs::read(dir.join("fresh")).unwrap());
            link(false);
            assert!(dir.join("cache").is_file());
            assert_eq!(expected, std::fs::read(dir.join("out")).unwrap());
            assert_eq!(
                Command::new(dir.join("out")).status().unwrap().code(),
                Some(37)
            );
            assert!(link(false).contains("null-link"));
        }
    }
}
