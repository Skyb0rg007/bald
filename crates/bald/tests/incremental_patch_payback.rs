//! Broad successful patches must remain observations in the payback model.
use bald_relink_cost::{Cost, History};
use bald_test_support_incremental::{checked, compile_asm};
use std::path::Path;
use std::process::Command;

fn link(dir: &Path, cold: bool) -> String {
    checked(
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .current_dir(dir)
            .env("BALD_CACHE", if cold { "0" } else { "cache" })
            .args([
                "--no-fork",
                "--threads=1",
                "--stats",
                "--incremental",
                "--build-id=none",
                "-e",
                "entry",
                "entry.o",
                "@inputs.rsp",
                "-o",
                if cold { "fresh" } else { "out" },
            ]),
    )
}

fn history(dir: &Path) -> History {
    let bytes = std::fs::read(dir.join("cache.relink-policy")).unwrap();
    let word = |i: usize| u64::from_le_bytes(bytes[i * 8..i * 8 + 8].try_into().unwrap());
    History::decode(&bytes, word(1), word(2)).unwrap()
}

fn stage(dir: &Path, variant: &str) {
    for i in 0..128 {
        std::fs::copy(
            dir.join(format!("{variant}.o")),
            dir.join(format!("input-{i}.o")),
        )
        .unwrap();
    }
}

fn fixture() -> tempfile::TempDir {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    compile_asm(
        dir,
        "x86_64-linux-gnu",
        "entry",
        ".text\n.globl entry\nentry: ret\n.section .note.GNU-stack,\"\",@progbits\n",
    );
    for (name, value) in [("base", 1), ("body", 2)] {
        compile_asm(
            dir,
            "x86_64-linux-gnu",
            name,
            &format!(
                ".data\n.quad entry\n.fill 16384,1,{value}\n.section .note.GNU-stack,\"\",@progbits\n"
            ),
        );
    }
    std::fs::write(
        dir.join("inputs.rsp"),
        (0..128)
            .map(|i| format!("input-{i}.o\n"))
            .collect::<String>(),
    )
    .unwrap();
    stage(dir, "base");
    link(dir, false);
    temp
}

fn fresh_equal(dir: &Path) {
    link(dir, true);
    assert_eq!(
        std::fs::read(dir.join("out")).unwrap(),
        std::fs::read(dir.join("fresh")).unwrap()
    );
}

#[test]
fn initial_full_execution_and_broad_patches_are_measured() {
    let temp = fixture();
    let dir = temp.path();
    assert_eq!((history(dir).samples, history(dir).full_samples), (1, 1));
    for (index, variant) in ["body", "base"].into_iter().enumerate() {
        stage(dir, variant);
        let log = link(dir, false);
        assert!(log.contains("patch-link"), "{log}");
        assert_eq!(history(dir).samples, index as u64 + 2);
        assert_eq!(history(dir).outcomes.count_ones(), index as u32 + 1);
        fresh_equal(dir);
    }
    assert!(link(dir, false).contains("null-link"));
    let advice = std::fs::read(dir.join("cache.relink-policy")).unwrap();
    assert!(link(dir, false).contains("null-link"));
    assert_eq!(
        advice,
        std::fs::read(dir.join("cache.relink-policy")).unwrap()
    );
}

#[test]
fn measured_slow_patches_route_cold_at_the_patch_ceiling_then_recover() {
    let temp = fixture();
    let dir = temp.path();
    let mut h = history(dir);
    h.samples = 9;
    h.full_samples = 1;
    h.outcomes = 255;
    h.full = Cost {
        wall: 1_000_000,
        cpu: 1_000_000,
    };
    h.refresh = Cost {
        wall: 100_000,
        cpu: 100_000,
    };
    h.fast = Cost {
        wall: 100_000_000,
        cpu: 100_000_000,
    };
    std::fs::write(dir.join("cache.relink-policy"), h.encode()).unwrap();
    stage(dir, "body");
    let log = link(dir, false);
    assert!(log.contains("cache preparation deferred"), "{log}");
    fresh_equal(dir);
    assert!(link(dir, false).contains("null-link"));
    assert!(link(dir, false).contains("null-link"));
    std::fs::copy(dir.join("base.o"), dir.join("input-0.o")).unwrap();
    let recovery = link(dir, false);
    assert!(
        !recovery.contains("patch-link") && !recovery.contains("null-link"),
        "{recovery}"
    );
    fresh_equal(dir);
    std::fs::copy(dir.join("body.o"), dir.join("input-0.o")).unwrap();
    assert!(link(dir, false).contains("patch-link"));
    fresh_equal(dir);
}

#[test]
fn three_consistently_slow_patches_can_route_cold_and_recover() {
    let temp = fixture();
    let dir = temp.path();
    let mut h = history(dir);
    // Make the execution baseline deliberately cheap. Patch costs themselves
    // must still be observed from three actual successful invocations.
    h.full = Cost { wall: 1, cpu: 1 };
    h.refresh = Cost::default();
    std::fs::write(dir.join("cache.relink-policy"), h.encode()).unwrap();
    for variant in ["body", "base", "body"] {
        stage(dir, variant);
        let log = link(dir, false);
        assert!(log.contains("patch-link"), "{log}");
    }
    stage(dir, "base");
    let log = link(dir, false);
    assert!(log.contains("cache preparation deferred"), "{log}");
    fresh_equal(dir);
    assert!(link(dir, false).contains("null-link"));
    assert!(link(dir, false).contains("null-link"));
    std::fs::copy(dir.join("body.o"), dir.join("input-0.o")).unwrap();
    let recovery = link(dir, false);
    assert!(
        !recovery.contains("patch-link") && !recovery.contains("null-link"),
        "{recovery}"
    );
    fresh_equal(dir);
    std::fs::copy(dir.join("base.o"), dir.join("input-0.o")).unwrap();
    assert!(link(dir, false).contains("patch-link"));
    fresh_equal(dir);
}

#[test]
fn early_patch_evidence_does_not_displace_an_immediate_null_or_local_patch() {
    let temp = fixture();
    let dir = temp.path();
    let mut h = history(dir);
    h.full = Cost { wall: 1, cpu: 1 };
    h.refresh = Cost::default();
    std::fs::write(dir.join("cache.relink-policy"), h.encode()).unwrap();
    for variant in ["body", "base", "body"] {
        stage(dir, variant);
        assert!(link(dir, false).contains("patch-link"));
    }
    assert!(link(dir, false).contains("null-link"));
    std::fs::copy(dir.join("base.o"), dir.join("input-0.o")).unwrap();
    assert!(link(dir, false).contains("patch-link"));
    fresh_equal(dir);
}
