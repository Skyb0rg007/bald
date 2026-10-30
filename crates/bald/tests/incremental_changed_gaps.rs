//! Sparse ordinary-data edits preserve relocation fields and untouched gaps.
use bald_test_support_incremental::{checked, compile_asm};
use std::fs;
use std::process::Command;

#[test]
fn first_middle_last_and_all_gaps_match_full_links_and_run() {
    for incremental in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        compile_asm(
            dir,
            "x86_64-linux-gnu",
            "entry",
            ".text\n.globl entry\nentry: movzbl value(%rip), %edi\nmov $60, %eax\nsyscall\n.section .note.GNU-stack,\"\",@progbits\n",
        );
        let stage = |first, middle, tail, all, addend| {
            let mut body = String::from(".data\n.globl value\n");
            for gap in 0..17 {
                body.push_str(&format!(".quad entry+{addend}\n"));
                if gap == 0 {
                    body.push_str("value:\n");
                }
                let value = if all != 0 {
                    all
                } else if gap == 0 {
                    first
                } else if gap == 8 {
                    middle
                } else {
                    0
                };
                body.push_str(&format!(".byte {value}\n.space 7\n"));
            }
            body.push_str(&format!(
                ".fill 128,1,{tail}\n.section .note.GNU-stack,\"\",@progbits\n"
            ));
            compile_asm(dir, "x86_64-linux-gnu", "input", &body);
        };
        let link = |cold| {
            let mut command = Command::new(env!("CARGO_BIN_EXE_bald"));
            command
                .current_dir(dir)
                .env("BALD_CACHE", if cold { "0" } else { "cache" });
            if incremental {
                command.arg("--incremental");
            }
            checked(command.args([
                "--no-fork",
                "--threads=1",
                "--build-id=none",
                "--stats",
                "-e",
                "entry",
                "entry.o",
                "input.o",
                "-o",
                if cold { "fresh" } else { "out" },
            ]))
        };
        stage(1, 0, 0, 0, 0);
        link(false);
        for (first, middle, tail, all) in [
            (2, 0, 0, 0),
            (2, 3, 0, 0),
            (2, 3, 4, 0),
            (0, 0, 0, 5),
            (1, 0, 0, 0),
        ] {
            stage(first, middle, tail, all, 0);
            let patched = link(false);
            assert!(patched.contains("patch-link"), "{patched}");
            let output = fs::read(dir.join("out")).unwrap();
            assert_eq!(
                Command::new(dir.join("out")).status().unwrap().code(),
                Some(if all != 0 { all } else { first })
            );
            link(true);
            assert_eq!(output, fs::read(dir.join("fresh")).unwrap());
            assert!(link(false).contains("null-link"));
        }
        stage(1, 0, 0, 0, 8);
        assert!(!link(false).contains("patch-link"));
        let output = fs::read(dir.join("out")).unwrap();
        link(true);
        assert_eq!(output, fs::read(dir.join("fresh")).unwrap());
    }
}
