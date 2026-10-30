//! Broad successful patches must remain observations in the payback model.
use bald_relink_cost::{Cost, History};
use bald_test_support_incremental::{checked, compile_asm};
use std::path::Path;
use std::process::Command;

fn link(dir: &Path, cold: bool) -> String {
    link_mode(dir, cold, false)
}

fn link_mode(dir: &Path, cold: bool, fork: bool) -> String {
    checked(
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .current_dir(dir)
            .env("BALD_CACHE", if cold { "0" } else { "cache" })
            .args(
                [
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
                ]
                .into_iter()
                .filter(|arg| !fork || *arg != "--no-fork"),
            ),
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
    assert!(recovery.contains("lazy data patch"), "{recovery}");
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
    assert!(recovery.contains("lazy data patch"), "{recovery}");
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

#[test]
fn compact_broad_edits_preserve_measured_cold_advice_and_local_recovery() {
    for fork in [false, true] {
        let link = |dir: &Path, cold| link_mode(dir, cold, fork);
        let temp = fixture();
        let dir = temp.path();
        slow_patch_advice(dir);
        stage(dir, "body");
        let cold = link(dir, false);
        assert!(
            cold.contains("cache preparation deferred"),
            "fork={fork}: {cold}"
        );
        wait_samples(dir, 10);
        let primary = std::fs::read(dir.join("cache")).unwrap();
        for variant in ["base", "body", "base"] {
            let samples = history(dir).samples;
            stage(dir, variant);
            let log = link(dir, false);
            assert!(log.contains("measured cold continuation"), "{log}");
            wait_samples(dir, samples + 1);
            assert!(history(dir).skipped);
            assert_eq!(history(dir).samples, samples + 1);
            assert_eq!(primary, std::fs::read(dir.join("cache")).unwrap());
            fresh_equal(dir);
        }
        let advice = std::fs::read(dir.join("cache.relink-policy")).unwrap();
        let binding = history(dir).cold_inputs;
        for _ in 0..2 {
            assert!(link(dir, false).contains("null-link"));
        }
        let mut after_null = history(dir);
        after_null.cold_inputs = binding;
        assert_eq!(
            after_null.encode(),
            advice,
            "null must preserve model observations"
        );
        std::fs::copy(dir.join("body.o"), dir.join("input-0.o")).unwrap();
        let local = link(dir, false);
        assert!(local.contains("lazy data patch"), "{local}");
        fresh_equal(dir);
    }
}

#[test]
fn damaged_cold_advice_keeps_the_complete_compact_patch_proof() {
    for damage in ["history", "inputs"] {
        let temp = fixture();
        let dir = temp.path();
        slow_patch_advice(dir);
        stage(dir, "body");
        assert!(link(dir, false).contains("cache preparation deferred"));
        let name = if damage == "history" {
            "cache.relink-policy"
        } else {
            "cache.relink-policy.inputs"
        };
        let mut bytes = std::fs::read(dir.join(name)).unwrap();
        bytes[0] ^= 1;
        std::fs::write(dir.join(name), bytes).unwrap();
        stage(dir, "base");
        let log = link(dir, false);
        assert!(log.contains("lazy data patch"), "{damage}: {log}");
        assert!(!log.contains("cold execution"), "{damage}: {log}");
        fresh_equal(dir);
    }
}

fn slow_patch_advice(dir: &Path) {
    let mut h = history(dir);
    h.samples = 9;
    h.outcomes = 255;
    h.full = Cost { wall: 1, cpu: 1 };
    h.refresh = Cost::default();
    h.fast = Cost {
        wall: 100_000_000,
        cpu: 100_000_000,
    };
    std::fs::write(dir.join("cache.relink-policy"), h.encode()).unwrap();
}

fn wait_samples(dir: &Path, expected: u64) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while history(dir).samples != expected && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    assert_eq!(history(dir).samples, expected);
}

#[test]
fn broad_compact_edits_keep_expensive_unchanged_work() {
    let temp = fixture();
    let dir = temp.path();
    for (name, value) in [("big", 1), ("big-next", 2)] {
        compile_asm(
            dir,
            "x86_64-linux-gnu",
            name,
            &format!(
                ".data\n.quad entry\n.fill 131072,1,{value}\n.section .note.GNU-stack,\"\",@progbits\n"
            ),
        );
    }
    let mut response = std::fs::read_to_string(dir.join("inputs.rsp")).unwrap();
    response.push_str("big.o\n");
    std::fs::write(dir.join("inputs.rsp"), response).unwrap();
    std::fs::remove_file(dir.join("cache")).unwrap();
    link(dir, false);
    slow_patch_advice(dir);
    stage(dir, "body");
    std::fs::copy(dir.join("big-next.o"), dir.join("big.o")).unwrap();
    let cold = link(dir, false);
    assert!(cold.contains("cache preparation deferred"), "{cold}");
    stage(dir, "base");
    let log = link(dir, false);
    assert!(log.contains("lazy data patch"), "{log}");
    assert!(!log.contains("cold execution"), "{log}");
    fresh_equal(dir);
}

#[test]
fn compact_null_preserves_cold_summary_for_the_next_broad_change() {
    let temp = fixture();
    let dir = temp.path();
    let prior = history(dir);
    let mut h = History {
        executable: prior.executable,
        arguments: prior.arguments,
        ..History::default()
    };
    h.samples = 32;
    h.full_samples = 32;
    h.full = Cost {
        wall: 10_000_000,
        cpu: 10_000_000,
    };
    h.refresh = Cost {
        wall: 100_000_000,
        cpu: 100_000_000,
    };
    std::fs::write(dir.join("cache.relink-policy"), h.encode()).unwrap();
    stage(dir, "body");
    let cold = link(dir, false);
    assert!(cold.contains("cache preparation deferred"), "{cold}");
    stage(dir, "base");
    let cold_again = link(dir, false);
    assert!(
        cold_again.contains("cache preparation deferred"),
        "{cold_again}"
    );
    fresh_equal(dir);
    let null_log = link(dir, false);
    assert!(null_log.contains("null-link"), "{null_log}");
    let history_after_null = history(dir);
    stage(dir, "body");
    let after_null = link(dir, false);
    assert!(
        after_null.contains("cache preparation deferred"),
        "{after_null}; null {null_log}; history {history_after_null:?}"
    );
    fresh_equal(dir);
    for index in 0..128 {
        std::fs::File::open(dir.join(format!("input-{index}.o")))
            .unwrap()
            .set_modified(std::time::SystemTime::now())
            .unwrap();
    }
    let timestamp_only = link(dir, false);
    assert!(
        timestamp_only.contains("null-link") || timestamp_only.contains("lazy data patch"),
        "{timestamp_only}"
    );
    fresh_equal(dir);
    assert!(link(dir, false).contains("null-link"));
    std::fs::copy(dir.join("base.o"), dir.join("input-0.o")).unwrap();
    let patch = link(dir, false);
    assert!(patch.contains("lazy data patch"), "{patch}");
    fresh_equal(dir);
}
