//! Raw small inputs retain identity/digest checks across full replans and patches.
#![cfg(target_os = "linux")]
use bald_test_support_incremental::{checked, compile_asm};
use std::process::Command;
#[test]
fn small_raw_inputs_survive_resize_patch_revert_and_pool_corruption() {
    for relocations in [1, 513] {
        exercise(false, relocations);
        exercise(true, relocations);
    }
}
fn exercise(thin: bool, relocations: usize) {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    compile_asm(
        dir,
        "x86_64-linux-gnu",
        "entry",
        ".text\n.globl entry\nentry: ret\n",
    );
    for (name, size, value) in [("base", 4096, 1), ("grown", 4112, 2), ("body", 4096, 9)] {
        compile_asm(
            dir,
            "x86_64-linux-gnu",
            name,
            &format!(
                ".data\n.local payload\npayload:\n.rept {relocations}\n.quad entry\n.endr\n.fill 32,1,0\n.fill {size},1,{value}\n.section .note.GNU-stack,\"\",@progbits\n"
            ),
        );
    }
    let stage = |variant: &str, i| {
        std::fs::copy(
            dir.join(format!("{variant}.o")),
            dir.join(format!("input{i}.o")),
        )
        .unwrap();
    };
    for i in 0..64 {
        stage("base", i);
    }
    let inputs: Vec<_> = (0..64).map(|i| format!("input{i}.o")).collect();
    if thin {
        checked(
            Command::new("llvm-ar")
                .current_dir(dir)
                .args(["rcT", "lib.a"])
                .args(&inputs),
        );
    }
    let arguments = if thin {
        vec![
            "--whole-archive".to_owned(),
            "lib.a".to_owned(),
            "--no-whole-archive".to_owned(),
        ]
    } else {
        inputs
    };
    let link = |cold| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_bald"));
        c.current_dir(dir)
            .env("BALD_CACHE", if cold { "0" } else { "cache" });
        checked(
            c.args([
                "--no-fork",
                "--threads=1",
                "--build-id=none",
                "--stats",
                "-e",
                "entry",
                "entry.o",
            ])
            .args(&arguments)
            .args(["-o", if cold { "cold-out" } else { "out" }]),
        )
    };
    std::thread::sleep(std::time::Duration::from_millis(50));
    link(false);
    if !thin {
        let original = std::fs::read(dir.join("input0.o")).unwrap();
        let rejected = Command::new(env!("CARGO_BIN_EXE_bald"))
            .current_dir(dir)
            .env("BALD_CACHE", "cache")
            .args([
                "--no-fork",
                "--threads=1",
                "--build-id=none",
                "-e",
                "entry",
                "entry.o",
            ])
            .args(&arguments)
            .args(["-o", "input0.o"])
            .output()
            .unwrap();
        assert!(!rejected.status.success());
        assert!(String::from_utf8_lossy(&rejected.stderr).contains("same as output file"));
        assert_eq!(original, std::fs::read(dir.join("input0.o")).unwrap());
        link(false);
    }
    let initial = std::fs::metadata(dir.join("cache.inputs")).unwrap().len();
    let raw_len = std::fs::metadata(dir.join("base.o")).unwrap().len();
    let entry_len = std::fs::metadata(dir.join("entry.o")).unwrap().len();
    assert!(
        initial > raw_len && initial < raw_len + entry_len + 128,
        "identical raw objects share one value"
    );
    for (step, (variant, i)) in [("grown", 0), ("body", 1), ("grown", 2), ("base", 0)]
        .into_iter()
        .enumerate()
    {
        stage(variant, i);
        let log = link(false);
        if step == 0 {
            assert!(
                std::fs::metadata(dir.join("cache.inputs")).unwrap().len()
                    < initial + raw_len + 128
            );
        }
        if step == 1 {
            assert!(log.contains("patch-link"), "{log}");
        }
        let expected = std::fs::read(dir.join("out")).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert!(link(false).contains("null-link"));
        link(true);
        assert_eq!(
            expected,
            std::fs::read(dir.join("cold-out")).unwrap(),
            "{variant} {i}"
        );
    }
    let base = std::fs::read(dir.join("base.o")).unwrap();
    let mut pool = std::fs::read(dir.join("cache.inputs")).unwrap();
    let at = pool.windows(base.len()).position(|s| s == base).unwrap();
    pool[at + 100] ^= 1;
    std::fs::write(dir.join("cache.inputs"), pool).unwrap();
    stage("base", 2);
    link(false);
    let expected = std::fs::read(dir.join("out")).unwrap();
    link(true);
    assert_eq!(expected, std::fs::read(dir.join("cold-out")).unwrap());
}
