//! A budgeted full rebuild must leave the next localized relink usable.
use bald_test_support_incremental::{checked, compile_asm};
use std::process::Command;

#[test]
fn broad_edits_rebuild_then_null_and_local_edits_still_patch() {
    for size in [16384, 16400] {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        compile_asm(
            dir,
            "x86_64-linux-gnu",
            "entry",
            ".text\n.globl entry\nentry: ret\n.section .debug_blob,\"\",@progbits\n.fill 8192,1,7\n",
        );
        for (name, size, value) in [("base", 16384, 1), ("body", size, 2), ("next", size, 3)] {
            compile_asm(
                dir,
                "x86_64-linux-gnu",
                name,
                &format!(".data\n.quad entry\n.fill 32,1,0\n.fill {size},1,{value}\n"),
            );
        }
        let limit = bald_performance_policy::fast_relink::PRODUCTION.patch_count_limit();
        let inputs: Vec<_> = (0..limit + 1).map(|i| format!("input-{i}.o")).collect();
        std::fs::write(dir.join("inputs.rsp"), inputs.join("\n")).unwrap();
        let stage = |variant: &str| {
            for name in &inputs {
                std::fs::copy(dir.join(variant), dir.join(name)).unwrap();
            }
        };
        let link = |cold| {
            checked(
                Command::new(env!("CARGO_BIN_EXE_bald"))
                    .current_dir(dir)
                    .env("BALD_CACHE", if cold { "0" } else { "cache" })
                    .args([
                        "--no-fork",
                        "--threads=1",
                        "--stats",
                        "--incremental",
                        "--compress-debug-sections=zlib",
                        "--build-id=none",
                        "-e",
                        "entry",
                        "entry.o",
                        "@inputs.rsp",
                        "-o",
                        "out",
                    ]),
            )
        };
        stage("base.o");
        link(false);
        // Many changed timestamps alone are still a null link, not broad edits.
        stage("base.o");
        let churn = link(false);
        assert!(churn.contains("null-link"), "{churn}");
        stage("body.o");
        let rebuild = link(false);
        let strategy = if size == 16384 {
            "full rebuild"
        } else {
            "structural replan"
        };
        assert!(
            rebuild.contains(&format!("relink strategy: {strategy}")),
            "{rebuild}"
        );
        assert!(rebuild.contains("performance policy:"), "{rebuild}");
        assert!(!rebuild.contains("patch-link") && !rebuild.contains("null-link"));
        if size == 16384 {
            assert!(!rebuild.contains("incremental replan:"), "{rebuild}");
        } else {
            assert!(
                rebuild.contains("incremental compression: reused 1 groups, rebuilt 0 groups"),
                "{rebuild}"
            );
        }
        let rebuilt = std::fs::read(dir.join("out")).unwrap();
        assert!(link(false).contains("null-link"));
        // Exercise the newly published cache before any cold verification
        // can replace the output and force another recording generation.
        std::fs::copy(dir.join("next.o"), dir.join(&inputs[0])).unwrap();
        let patch = link(false);
        assert!(patch.contains("patch-link"), "{patch}");
        let patched = std::fs::read(dir.join("out")).unwrap();
        assert!(link(false).contains("null-link"));
        link(true);
        assert_eq!(patched, std::fs::read(dir.join("out")).unwrap());
        stage("body.o");
        link(true);
        assert_eq!(rebuilt, std::fs::read(dir.join("out")).unwrap());
        assert_ne!(patched, rebuilt);
    }
}

#[test]
fn direct_word_rebuilds_still_report_relocation_overflow() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    compile_asm(
        dir,
        "x86_64-linux-gnu",
        "entry",
        ".text\n.globl entry\nentry: ret\n",
    );
    compile_asm(
        dir,
        "x86_64-linux-gnu",
        "input",
        ".data\n.long entry+4294967295\n.fill 8192,1,0\n",
    );
    for cache in ["cache", "0"] {
        let result = Command::new(env!("CARGO_BIN_EXE_bald"))
            .current_dir(dir)
            .env("BALD_CACHE", cache)
            .args([
                "--no-fork",
                "--threads=1",
                "-e",
                "entry",
                "entry.o",
                "input.o",
                "-o",
                "out",
            ])
            .output()
            .unwrap();
        assert!(!result.status.success());
        let error = String::from_utf8_lossy(&result.stderr);
        assert!(error.contains("out of range for R_X86_64_32"), "{error}");
    }
}
