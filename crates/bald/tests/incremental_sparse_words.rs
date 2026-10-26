//! Sparse results retain structural reuse without retaining plain section bytes.
use bald_test_support_incremental::{checked, compile_asm};
use std::process::Command;

#[test]
fn sparse_history_replays_and_body_edits_match_cold_output() {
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
    assert!(
        std::fs::metadata(dir.join("cache.elf-reuse"))
            .unwrap()
            .len()
            < 16 << 10
    );
    // Revisit an old structural generation: its compact result must still hit.
    stage(6 << 20, 1);
    let log = link(false);
    assert!(log.contains("1 relocated"), "{log}");
    let reused = std::fs::read(dir.join("out")).unwrap();
    link(true);
    assert_eq!(reused, std::fs::read(dir.join("out")).unwrap());
    link(false);
    // A forced replan may reuse words across edits to unrelated plain bytes.
    stage(6 << 20, 99);
    std::fs::write(dir.join("out"), b"force structural relinking").unwrap();
    let log = link(false);
    assert!(log.contains("1 relocated"), "{log}");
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
