//! Medium batch reads preserve data patches, timestamp repair and relocation refusals.
#![cfg(target_os = "linux")]
use bald_test_support_incremental::{checked, compile_asm};
use std::process::Command;

#[test]
fn medium_batches_match_full_links_and_keep_relocation_changes_out_of_patches() {
    for (incremental, threads, default_cache) in [
        (false, 1, false),
        (true, 1, false),
        (false, 4, false),
        (true, 4, false),
        (false, 4, true),
        (true, 4, true),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        compile_asm(
            dir,
            "x86_64-linux-gnu",
            "entry",
            ".text\n.globl entry\nentry: movzbl value(%rip), %edi\nmov $60, %eax\nsyscall\n.section .note.GNU-stack,\"\",@progbits\n",
        );
        for (name, value, addend) in [("base", 1, 0), ("body", 2, 0), ("reloc", 3, 8)] {
            for first in [false, true] {
                let symbol = if first { ".globl value\nvalue:\n" } else { "" };
                compile_asm(
                    dir,
                    "x86_64-linux-gnu",
                    &format!("{name}-{first}"),
                    &format!(
                        ".data\n.quad entry+{addend}\n.fill 32,1,0\n{symbol}.fill 81920,1,{value}\n.section .note.GNU-stack,\"\",@progbits\n"
                    ),
                );
            }
        }
        let inputs: Vec<_> = (0..64).map(|i| format!("input-{i}.o")).collect();
        let stage = |variant| {
            for (index, path) in inputs.iter().enumerate() {
                std::fs::copy(
                    dir.join(format!("{variant}-{}.o", index == 0)),
                    dir.join(path),
                )
                .unwrap();
            }
        };
        let link = |cold: bool| {
            let mut command = Command::new(env!("CARGO_BIN_EXE_bald"));
            command.current_dir(dir);
            if default_cache && !cold {
                command.env_remove("BALD_CACHE");
            } else {
                command.env("BALD_CACHE", if cold { "0" } else { "cache" });
            }
            if incremental {
                command.arg("--incremental");
            }
            checked(
                command
                    .arg(format!("--threads={threads}"))
                    .args([
                        "--no-fork",
                        "--build-id=none",
                        "--stats",
                        "-e",
                        "entry",
                        "entry.o",
                    ])
                    .args(&inputs)
                    .args(["-o", if cold { "fresh" } else { "out" }]),
            )
        };
        let fresh_equal = |exit| {
            let output = std::fs::read(dir.join("out")).unwrap();
            assert_eq!(
                Command::new(dir.join("out")).status().unwrap().code(),
                Some(exit)
            );
            link(true);
            assert_eq!(output, std::fs::read(dir.join("fresh")).unwrap());
        };
        stage("base");
        link(false);
        stage("body");
        let patched = link(false);
        assert!(patched.contains("patch-link"), "{patched}");
        fresh_equal(2);
        stage("body");
        let repaired = link(false);
        assert!(repaired.contains("null-link"), "{repaired}");
        fresh_equal(2);
        for (index, path) in inputs.iter().enumerate() {
            let variant = if index < 8 { "base" } else { "body" };
            std::fs::copy(
                dir.join(format!("{variant}-{}.o", index == 0)),
                dir.join(path),
            )
            .unwrap();
        }
        let mixed = link(false);
        assert!(mixed.contains("patch-link"), "{mixed}");
        fresh_equal(1);
        assert!(link(false).contains("null-link"));
        stage("reloc");
        let changed_relocation = link(false);
        assert!(
            !changed_relocation.contains("patch-link"),
            "{changed_relocation}"
        );
        if incremental {
            assert!(
                changed_relocation.contains("landing-pad facts"),
                "{changed_relocation}"
            );
        }
        fresh_equal(3);
        let cache = if default_cache {
            "out.bald-cache"
        } else {
            "cache"
        };
        std::fs::write(dir.join(cache), b"invalid cache").unwrap();
        stage("base");
        let invalid_cache = link(false);
        assert!(!invalid_cache.contains("patch-link"), "{invalid_cache}");
        fresh_equal(1);
    }
}
