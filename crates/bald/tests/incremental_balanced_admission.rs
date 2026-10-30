//! Ordering refusals must retain timestamp repairs and publish a reusable full link.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use bald_test_support_incremental::{checked, compile_asm};
use std::process::Command;

#[test]
fn balanced_ordering_rebuilds_changed_bytes_but_keeps_null_proofs() {
    for (incremental, threads) in [(false, 1), (true, 1), (false, 4), (true, 4)] {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        compile_asm(
            dir,
            "x86_64-linux-gnu",
            "entry",
            ".text\n.globl entry\nentry: movzbl value(%rip),%edi\nmov $60,%eax\nsyscall\n.section .note.GNU-stack,\"\",@progbits\n",
        );
        for (name, bytes, value) in [("base", 81920, 1), ("body", 81920, 2), ("resize", 81936, 3)] {
            for first in [false, true] {
                let symbol = if first { ".globl value\nvalue:\n" } else { "" };
                compile_asm(
                    dir,
                    "x86_64-linux-gnu",
                    &format!("{name}-{first}"),
                    &format!(
                        ".data\n.quad entry\n.fill 32,1,0\n{symbol}.fill {bytes},1,{value}\n.section .note.GNU-stack,\"\",@progbits\n"
                    ),
                );
            }
        }
        let inputs: Vec<_> = (0..64).map(|i| format!("input-{i}.o")).collect();
        let stage = |variant| {
            for (index, name) in inputs.iter().enumerate() {
                std::fs::copy(
                    dir.join(format!("{variant}-{}.o", index == 0)),
                    dir.join(name),
                )
                .unwrap();
            }
        };
        let link = |cold| {
            let mut command = Command::new(env!("CARGO_BIN_EXE_bald"));
            command
                .current_dir(dir)
                .env("BALD_CACHE", if cold { "0" } else { "cache" });
            if incremental {
                command.arg("--incremental");
            }
            checked(
                command
                    .arg(format!("--threads={threads}"))
                    .args([
                        "--no-fork",
                        "--stats",
                        "--build-id=none",
                        "--bp-compression-sort=data",
                        "-e",
                        "entry",
                        "entry.o",
                    ])
                    .args(&inputs)
                    .args(["-o", if cold { "fresh" } else { "out" }]),
            )
        };
        let fresh_equal = |exit| {
            let actual = std::fs::read(dir.join("out")).unwrap();
            assert_eq!(
                Command::new(dir.join("out")).status().unwrap().code(),
                Some(exit)
            );
            link(true);
            assert_eq!(actual, std::fs::read(dir.join("fresh")).unwrap());
        };
        stage("base");
        link(false);
        assert!(link(false).contains("null-link"));
        stage("base"); // Every identity changes, but the content is identical.
        assert!(link(false).contains("null-link"));
        fresh_equal(1);
        stage("body");
        let changed = link(false);
        assert!(
            changed.contains("changed input bytes affect section ordering"),
            "{changed}"
        );
        assert!(!changed.contains("patch-link"), "{changed}");
        fresh_equal(2);
        assert!(link(false).contains("null-link"));
        // A few changed inputs amid timestamp repairs must still rebuild.
        stage("body");
        for (index, name) in inputs.iter().enumerate().take(8) {
            std::fs::copy(dir.join(format!("base-{}.o", index == 0)), dir.join(name)).unwrap();
        }
        assert!(!link(false).contains("patch-link"));
        fresh_equal(1);
        assert!(link(false).contains("null-link"));
        stage("resize");
        assert!(!link(false).contains("patch-link"));
        fresh_equal(3);
        assert!(link(false).contains("null-link"));
    }
}
