//! Large mapped candidates retain ordinary patch, repair and fallback proofs.
use bald_test_support_incremental::{checked, compile_asm};
use std::path::Path;
use std::process::Command;

fn stage(dir: &Path, variant: &str, archive: bool) {
    std::fs::copy(dir.join(format!("{variant}.o")), dir.join("input.o")).unwrap();
    if archive {
        checked(
            Command::new("llvm-ar")
                .current_dir(dir)
                .args(["rcs", "input.a", "input.o"]),
        );
    }
}

#[test]
fn mapped_loose_archived_and_transcoded_edits_agree_with_cold_links() {
    for (triple, pointer, archive) in [
        ("x86_64-linux-gnu", ".quad", false),
        ("x86_64-linux-gnu", ".quad", true),
        ("i386-linux-gnu", ".long", false),
        ("i386-linux-gnu", ".long", true),
        ("aarch64_be-linux-gnu", ".quad", false),
        ("aarch64_be-linux-gnu", ".quad", true),
    ] {
        for incremental in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let dir = temp.path();
            for (name, size, value) in [
                ("base", 6 << 20, 1),
                ("body", 6 << 20, 2),
                ("resize", (6 << 20) + 16, 3),
            ] {
                compile_asm(
                    dir,
                    triple,
                    name,
                    &format!(
                        ".text\n.globl entry\nentry: ret\n.data\n{pointer} entry\n.fill 32,1,0\n.fill {size},1,{value}\n.section .note.GNU-stack,\"\",@progbits\n"
                    ),
                );
            }
            let link = |cold: bool| {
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
                    "--stats",
                    "--build-id=none",
                    "-e",
                    "entry",
                    if archive { "input.a" } else { "input.o" },
                    "-o",
                    "out",
                ]))
            };
            stage(dir, "base", archive);
            link(false);
            stage(dir, "body", archive);
            let log = link(false);
            assert!(
                log.contains("patch-link"),
                "{triple}, archive={archive}, incremental={incremental}: {log}"
            );
            let patched = std::fs::read(dir.join("out")).unwrap();
            // Same bytes with a new identity must still prove a null repair.
            stage(dir, "body", archive);
            let log = link(false);
            assert!(log.contains("null-link"), "{log}");
            link(true);
            assert_eq!(patched, std::fs::read(dir.join("out")).unwrap());
            link(false);
            stage(dir, "resize", archive);
            let log = link(false);
            if !incremental {
                assert!(!log.contains("patch-link"), "{log}");
            }
            let replanned = std::fs::read(dir.join("out")).unwrap();
            link(true);
            assert_eq!(replanned, std::fs::read(dir.join("out")).unwrap());
        }
    }
}
