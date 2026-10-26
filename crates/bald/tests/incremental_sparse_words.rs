//! Cheap data words are rebuilt while structural and patch caches remain usable.
use bald_test_support_incremental::{checked, compile_asm};
use std::process::Command;

#[test]
fn small_absolute_words_keep_current_bindings_without_result_publication() {
    for (sites, mixed) in [(1, false), (4, false), (32, false), (1, true)] {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        compile_asm(
            dir,
            "x86_64-linux-gnu",
            "entry",
            ".text\n.globl entry\nentry: ret\n",
        );
        let link = |cold| {
            checked(
                Command::new(env!("CARGO_BIN_EXE_bald"))
                    .current_dir(dir)
                    .env("BALD_CACHE", if cold { "0" } else { "cache" })
                    .args([
                        "--no-fork",
                        "--threads=1",
                        "--stats",
                        "--build-id=none",
                        "-e",
                        "entry",
                        "entry.o",
                        "input.o",
                        "-o",
                        if cold { "cold-out" } else { "out" },
                    ]),
            )
        };
        let mut previous = None;
        for addend in [0, 19, 0] {
            let relative = if mixed { ".long entry-.\n" } else { "" };
            compile_asm(
                dir,
                "x86_64-linux-gnu",
                "input",
                &format!(".data\n.rept {sites}\n.quad entry+{addend}\n.endr\n{relative}"),
            );
            link(false);
            assert_eq!(dir.join("cache.elf-reuse").exists(), mixed);
            let actual = std::fs::read(dir.join("out")).unwrap();
            link(true);
            assert_eq!(actual, std::fs::read(dir.join("cold-out")).unwrap());
            if let Some(old) = previous {
                assert_ne!(actual, old);
            }
            previous = Some(actual);
        }
    }
}

#[test]
fn sparse_history_and_body_edits_match_cold_without_result_publication() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    compile_asm(
        dir,
        "x86_64-linux-gnu",
        "entry",
        ".text\n.globl entry\nentry: ret\n.section .note.GNU-stack,\"\",@progbits\n",
    );
    let link = |cold: bool| {
        checked(
            Command::new(env!("CARGO_BIN_EXE_bald"))
                .current_dir(dir)
                .env("BALD_CACHE", if cold { "0" } else { "cache" })
                .args([
                    "--no-fork",
                    "--threads=1",
                    "--stats",
                    "--build-id=none",
                    "-e",
                    "entry",
                    "entry.o",
                    "input.o",
                    "-o",
                    "out",
                ]),
        )
    };
    let stage = |size, value| {
        compile_asm(
            dir,
            "x86_64-linux-gnu",
            "input",
            &format!(
                ".data\n.quad entry\n.fill 32,1,0\n.fill {size},1,{value}\n.section .note.GNU-stack,\"\",@progbits\n"
            ),
        );
    };
    for generation in 0..14 {
        stage((6 << 20) + generation * 16, generation + 1);
        let log = link(false);
        assert!(
            !log.contains("patch-link") && !log.contains("null-link"),
            "{log}"
        );
    }
    assert!(!dir.join("cache.elf-reuse").exists());
    // Revisit an old structural generation without storing trivial work.
    stage(6 << 20, 1);
    let log = link(false);
    assert!(!log.contains("1 relocated"), "{log}");
    let reused = std::fs::read(dir.join("out")).unwrap();
    link(true);
    assert_eq!(reused, std::fs::read(dir.join("out")).unwrap());
    link(false);
    // A forced replan still copies all current plain bytes and applies words.
    stage(6 << 20, 99);
    std::fs::write(dir.join("out"), b"force structural relinking").unwrap();
    let log = link(false);
    assert!(!log.contains("1 relocated"), "{log}");
    let refreshed = std::fs::read(dir.join("out")).unwrap();
    link(true);
    assert_eq!(refreshed, std::fs::read(dir.join("out")).unwrap());
    assert_ne!(refreshed, reused);
    link(false);
    // A same-size patch must still copy new bytes, preserving relocated words.
    stage(6 << 20, 100);
    let log = link(false);
    assert!(log.contains("patch-link"), "{log}");
    let patched = std::fs::read(dir.join("out")).unwrap();
    assert!(link(false).contains("null-link"));
    link(true);
    assert_eq!(patched, std::fs::read(dir.join("out")).unwrap());
    assert_ne!(patched, reused);
    // The word's semantic dependencies remain authoritative.
    compile_asm(
        dir,
        "x86_64-linux-gnu",
        "input",
        &format!(
            ".data\n.quad entry+17\n.fill 32,1,0\n.fill {},1,100\n.section .note.GNU-stack,\"\",@progbits\n",
            6 << 20
        ),
    );
    let log = link(false);
    assert!(!log.contains("1 relocated"), "{log}");
    let rebound = std::fs::read(dir.join("out")).unwrap();
    link(true);
    assert_eq!(rebound, std::fs::read(dir.join("out")).unwrap());
    assert_ne!(rebound, patched);
}

#[test]
fn data_words_choose_direct_rebuild_across_types_and_densities() {
    for (sites, tail, cached) in [
        (1, "", false),
        (32, "", false),
        (512, "", false),
        (513, "", false),
        (4096, "", false),
        (513, ".quad entry-.\n", false),
        (513, ".long entry\n", false),
        (513, ".long entry-.\n", false),
        (513, ".reloc ., R_X86_64_32S, entry\n.long 0\n", false),
        (513, ".quad entry@GOT\n", true),
        (513, ".quad entry@GOT\n.quad entry\n", true),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        compile_asm(
            dir,
            "x86_64-linux-gnu",
            "entry",
            ".text\n.globl entry\nentry: ret\n",
        );
        let link = |cold| {
            checked(
                Command::new(env!("CARGO_BIN_EXE_bald"))
                    .current_dir(dir)
                    .env("BALD_CACHE", if cold { "0" } else { "cache" })
                    .args([
                        "--no-fork",
                        "--threads=1",
                        "--build-id=none",
                        "--stats",
                        "-e",
                        "entry",
                        "entry.o",
                        "input.o",
                        "-o",
                        "out",
                    ]),
            )
        };
        let source = |generation, value| {
            format!(
                ".data\n.rept {sites}\n.quad entry+{generation}\n.endr\n{}\n.fill 32,1,0\n.fill {},1,{value}\n",
                tail,
                (6 << 20) + generation * 16,
            )
        };
        for generation in 0..2 {
            compile_asm(
                dir,
                "x86_64-linux-gnu",
                "input",
                &source(generation, generation + 3),
            );
            let log = link(false);
            assert!(
                !log.contains("patch-link") && !log.contains("null-link"),
                "{log}"
            );
            assert_eq!(dir.join("cache.elf-reuse").exists(), cached);
            assert!(link(false).contains("null-link"));
            if generation == 1 {
                compile_asm(dir, "x86_64-linux-gnu", "input", &source(generation, 9));
                let patch = link(false);
                assert!(
                    patch.contains("patch-link"),
                    "sites={sites}, tail={tail}: {patch}"
                );
                assert!(link(false).contains("null-link"));
            }
            let actual = std::fs::read(dir.join("out")).unwrap();
            link(true);
            assert_eq!(actual, std::fs::read(dir.join("out")).unwrap());
        }
    }
}
