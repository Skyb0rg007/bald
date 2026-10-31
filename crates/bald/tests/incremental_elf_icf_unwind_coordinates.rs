//! Unrelated CFI growth must not invalidate fixed functions' candidate analyses.
use bald_test_support_incremental::{cache, checked};
use std::path::Path;
use std::process::Command;
fn link(dir: &Path, fresh: bool) -> String {
    checked(
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .current_dir(dir)
            .args([
                "--no-fork",
                "--threads=1",
                "--stats",
                "--icf=all",
                "--build-id=none",
                "-e",
                "entry",
                "input.o",
                "-o",
                if fresh { "scratch/out" } else { "out" },
            ])
            .env("BALD_CACHE", cache(dir, fresh)),
    )
}
fn run(triple: &str, arm: bool) {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    std::fs::create_dir(dir.join("scratch")).unwrap();
    for (step, grow) in [false, true, false].into_iter().enumerate() {
        let first = if grow {
            ".cfi_escape 0x0e,0x10,0x0a,0x0b,0x0e,0x08\n"
        } else {
            ""
        };
        let body = if arm {
            "mov w0,#3\nret"
        } else {
            "mov $3,%eax\nret"
        };
        let mut source = String::new();
        for (i, name) in ["entry", "fixed1", "fixed2"].into_iter().enumerate() {
            source.push_str(&format!(".section .text.{name},\"ax\"\n.globl {name}\n{name}:\n.cfi_startproc\n{}{body}\n.cfi_endproc\n", if i == 0 {first} else {""}));
        }
        std::fs::write(dir.join("input.s"), source).unwrap();
        checked(
            Command::new("clang")
                .current_dir(dir)
                .args(["-target", triple, "-c", "input.s", "-o", "input.o"]),
        );
        if step > 0 {
            std::fs::remove_file(dir.join("out")).unwrap();
        }
        let log = link(dir, false);
        if step > 0 {
            let line = log
                .lines()
                .find(|line| line.contains("incremental icf-candidates: reused "))
                .unwrap_or_else(|| panic!("{log}"));
            let count: usize = line
                .split("reused ")
                .nth(1)
                .unwrap()
                .split_whitespace()
                .next()
                .unwrap()
                .parse()
                .unwrap();
            assert!(count >= 2, "{triple}: {log}");
        }
        link(dir, true);
        assert_eq!(
            std::fs::read(dir.join("out")).unwrap(),
            std::fs::read(dir.join("scratch/out")).unwrap()
        );
    }
}
#[test]
fn x64_unwind_record_growth() {
    run("x86_64-linux-gnu", false);
}
#[test]
fn arm_unwind_record_growth() {
    run("aarch64-linux-gnu", true);
}

#[test]
fn lld_cached_candidates_merge_after_code_edits() {
    let temp = bald_test_support_incremental::fixture();
    let dir = temp.path();
    let args = [
        "--no-fork",
        "--threads=1",
        "--stats",
        "--icf=all",
        "-e",
        "entry",
        "input.o",
    ];
    for value in [1, 2, 1, 3, 1] {
        let mut source = String::new();
        for (name, number) in [("entry", 0), ("f", 1), ("g", value)] {
            source.push_str(&format!(".section .text.{name},\"ax\"\n.globl {name}\n{name}: .cfi_startproc\nmov ${number},%eax\nret\n.cfi_endproc\n"));
        }
        bald_test_support_incremental::compile(dir, "x86_64-linux-gnu", "input", &source, false);
        let linker = dir.join("ld.lld");
        if !linker.exists() {
            bald_test_support_base::fs::make_file_link(
                bald_test_support_base::bald_executable(),
                &linker,
            )
            .unwrap();
        }
        for fresh in [false, true] {
            checked(
                Command::new(&linker)
                    .current_dir(dir)
                    .args(args)
                    .args(["-o", if fresh { "scratch/out" } else { "out" }])
                    .env("BALD_CACHE", cache(dir, fresh)),
            );
        }
        assert_eq!(
            std::fs::read(dir.join("out")).unwrap(),
            std::fs::read(dir.join("scratch/out")).unwrap()
        );
    }
}
