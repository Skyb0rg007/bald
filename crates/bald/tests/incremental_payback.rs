//! Whole-invocation cold routing must not strand or misassociate a cache.
use bald_relink_cost::{Cost, History};
use bald_test_support_incremental::{checked, compile_asm};
use std::path::Path;
use std::process::Command;

fn link(dir: &Path, cold: bool, extra: &[&str]) -> String {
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
                if cold { "reference" } else { "out" },
            ])
            .args(extra),
    )
}
fn fixture() -> tempfile::TempDir {
    fixture_with(&[])
}
fn fixture_with(extra: &[&str]) -> tempfile::TempDir {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    compile_asm(
        dir,
        "x86_64-linux-gnu",
        "entry",
        ".text\n.globl entry\nentry: ret\n.section .debug_blob,\"\",@progbits\n.fill 8192,1,7\n.section .note.GNU-stack,\"\",@progbits\n",
    );
    for (name, size, value) in [
        ("base", 16384, 1),
        ("resize", 16400, 2),
        ("local", 16384, 3),
        ("local-next", 16384, 4),
    ] {
        compile_asm(
            dir,
            "x86_64-linux-gnu",
            name,
            &format!(
                ".data\n.quad entry\n.fill 32,1,0\n.fill {size},1,{value}\n.section .note.GNU-stack,\"\",@progbits\n"
            ),
        );
    }
    std::fs::write(
        dir.join("inputs.rsp"),
        (0..129)
            .map(|i| format!("input-{i}.o\n"))
            .collect::<String>(),
    )
    .unwrap();
    stage(dir, "base");
    link(dir, false, extra);
    stage(dir, "resize");
    link(dir, false, extra);
    temp
}
fn stage(dir: &Path, variant: &str) {
    for i in 0..129 {
        std::fs::copy(
            dir.join(format!("{variant}.o")),
            dir.join(format!("input-{i}.o")),
        )
        .unwrap();
    }
}
fn history(dir: &Path) -> History {
    let bytes = std::fs::read(dir.join("cache.relink-policy")).unwrap();
    let word = |i: usize| u64::from_le_bytes(bytes[i * 8..i * 8 + 8].try_into().unwrap());
    History::decode(&bytes, word(1), word(2)).unwrap()
}
fn train(dir: &Path) {
    let mut h = if dir.join("cache.relink-policy").exists() {
        history(dir)
    } else {
        let bytes = std::fs::read(dir.join("cache")).unwrap();
        let word =
            |offset: usize| u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap());
        History {
            arguments: word(32),
            executable: word(104),
            ..History::default()
        }
    };
    h.samples = 32;
    h.full_samples = 32;
    h.outcomes = 0;
    h.cooldown = 0;
    h.full = Cost {
        wall: 10_000_000,
        cpu: 10_000_000,
    };
    h.refresh = Cost {
        wall: 100_000_000,
        cpu: 100_000_000,
    };
    std::fs::write(dir.join("cache.relink-policy"), h.encode()).unwrap();
}
fn fresh_equal(dir: &Path) {
    link(dir, true, &[]);
    assert_eq!(
        std::fs::read(dir.join("out")).unwrap(),
        std::fs::read(dir.join("reference")).unwrap()
    );
}
#[test]
fn cold_omits_all_recording_then_rearms_null_and_patch() {
    let temp = fixture();
    let dir = temp.path();
    train(dir);
    let mut before = std::fs::read(dir.join("cache")).unwrap();
    stage(dir, "base");
    let log = link(dir, false, &[]);
    assert!(
        log.contains("cold execution; cache preparation deferred"),
        "{log}"
    );
    assert!(
        !log.contains("patch-link") && !log.contains("null-link"),
        "{log}"
    );
    before[32..40].fill(0);
    before[112..120].fill(0);
    assert_eq!(
        before,
        std::fs::read(dir.join("cache")).unwrap(),
        "cold must leave only invalidated reuse keys"
    );
    assert!(history(dir).skipped);
    fresh_equal(dir);
    // Returning to the old cache's sizes is still a broad edit relative to
    // the preceding cold invocation, whose advisory summary stays current.
    for variant in ["resize", "base"] {
        stage(dir, variant);
        let cold = link(dir, false, &[]);
        assert!(cold.contains("cache preparation deferred"), "{cold}");
        assert_eq!(before, std::fs::read(dir.join("cache")).unwrap());
        fresh_equal(dir);
    }
    let rearm = link(dir, false, &[]);
    assert!(
        !rearm.contains("cold execution") && !rearm.contains("null-link"),
        "{rearm}"
    );
    assert!(!history(dir).skipped);
    assert_eq!(
        (
            history(dir).samples,
            history(dir).full_samples,
            history(dir).outcomes
        ),
        (1, 0, 1)
    );
    assert!(link(dir, false, &[]).contains("null-link"));
    let advice = std::fs::read(dir.join("cache.relink-policy")).unwrap();
    assert!(link(dir, false, &[]).contains("null-link"));
    assert_eq!(
        advice,
        std::fs::read(dir.join("cache.relink-policy")).unwrap(),
        "repeated fast links must not update advice"
    );
    std::fs::copy(dir.join("local.o"), dir.join("input-0.o")).unwrap();
    let patch = link(dir, false, &[]);
    assert!(patch.contains("patch-link"), "{patch}");
    fresh_equal(dir);
    stage(dir, "resize");
    assert!(!link(dir, false, &[]).contains("cold execution"));
    assert_eq!(
        history(dir).samples,
        0,
        "a full link after a fast episode resets stale odds"
    );
}
#[test]
fn corrupt_or_wrong_scope_advice_prepares_and_unknown_inputs_abstain() {
    for mode in [
        "corrupt",
        "arguments",
        "executable",
        "archive",
        "unchanged",
        "timestamp-only",
    ] {
        let temp = fixture();
        let dir = temp.path();
        train(dir);
        let path = dir.join("cache.relink-policy");
        let mut bytes = std::fs::read(&path).unwrap();
        match mode {
            "corrupt" => bytes[72] ^= 1,
            "arguments" | "executable" => {
                let mut h = history(dir);
                if mode == "arguments" {
                    h.arguments ^= 1;
                } else {
                    h.executable ^= 1;
                }
                bytes = h.encode();
            }
            _ => {}
        }
        std::fs::write(path, bytes).unwrap();
        if mode != "unchanged" {
            stage(dir, "base");
        }
        if mode == "archive" {
            checked(Command::new("llvm-ar").current_dir(dir).args([
                "rcs",
                "replacement.a",
                "base.o",
            ]));
            std::fs::copy(dir.join("replacement.a"), dir.join("input-0.o")).unwrap();
        } else if mode == "timestamp-only" {
            stage(dir, "resize");
        }
        let log = link(dir, false, &[]);
        assert!(!log.contains("cold execution"), "{mode}: {log}");
        fresh_equal(dir);
        assert!(link(dir, false, &[]).contains("null-link"), "{mode}");
    }
}

#[test]
fn measured_broad_same_size_edits_stay_cold_then_recover_local_reuse() {
    let temp = fixture();
    let dir = temp.path();
    stage(dir, "base");
    link(dir, false, &[]);
    train(dir);
    // The advisory summary must remember times as well as sizes: both these
    // generations have exactly the same sizes as the cached objects.
    for variant in ["local", "base", "local", "base"] {
        stage(dir, variant);
        let log = link(dir, false, &[]);
        assert!(log.contains("cache preparation deferred"), "{log}");
        fresh_equal(dir);
    }
    assert!(!link(dir, false, &[]).contains("cold execution"));
    assert!(link(dir, false, &[]).contains("null-link"));
    std::fs::copy(dir.join("local.o"), dir.join("input-0.o")).unwrap();
    let log = link(dir, false, &[]);
    assert!(log.contains("patch-link"), "{log}");
    fresh_equal(dir);
}
#[test]
fn valuable_compression_and_disabled_cache_do_not_enter_policy() {
    let extra = ["--compress-debug-sections=zlib"];
    let temp = fixture_with(&extra);
    let dir = temp.path();
    train(dir);
    stage(dir, "base");
    let log = link(dir, false, &extra);
    assert!(!log.contains("cold execution"), "{log}");
    std::fs::remove_file(dir.join("cache.relink-policy")).unwrap();
    stage(dir, "resize");
    link(dir, true, &[]);
    assert!(!dir.join("cache.relink-policy").exists());
}

#[cfg(unix)]
#[test]
fn inability_to_invalidate_retains_normal_recording() {
    use std::os::unix::fs::PermissionsExt;
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let temp = fixture();
    let dir = temp.path();
    train(dir);
    stage(dir, "base");
    std::fs::set_permissions(dir.join("cache"), std::fs::Permissions::from_mode(0o444)).unwrap();
    let log = link(dir, false, &[]);
    assert!(!log.contains("cold execution"), "{log}");
    fresh_equal(dir);
    assert!(link(dir, false, &[]).contains("null-link"));
}

#[test]
fn lost_cold_summary_rearms_and_localized_edit_after_cold_recovers() {
    for damage in ["missing", "truncated", "corrupt", "localized"] {
        let temp = fixture();
        let dir = temp.path();
        train(dir);
        stage(dir, "base");
        assert!(link(dir, false, &[]).contains("cache preparation deferred"));
        let path = dir.join("cache.relink-policy.inputs");
        match damage {
            "missing" => std::fs::remove_file(path).unwrap(),
            "truncated" => std::fs::write(path, b"short").unwrap(),
            "corrupt" => {
                let mut bytes = std::fs::read(&path).unwrap();
                bytes[24] ^= 1;
                std::fs::write(path, bytes).unwrap();
            }
            _ => {}
        }
        if damage == "localized" {
            std::fs::copy(dir.join("local.o"), dir.join("input-0.o")).unwrap();
        } else {
            stage(dir, "resize");
        }
        let rearm = link(dir, false, &[]);
        assert!(!rearm.contains("cold execution"), "{damage}: {rearm}");
        assert!(!history(dir).skipped);
        fresh_equal(dir);
        if damage == "localized" {
            std::fs::copy(dir.join("local-next.o"), dir.join("input-0.o")).unwrap();
            let patch = link(dir, false, &[]);
            assert!(patch.contains("patch-link"), "{patch}");
            fresh_equal(dir);
        } else {
            assert!(link(dir, false, &[]).contains("null-link"));
        }
    }
}

#[test]
fn tiny_outputs_do_not_pay_for_policy_history() {
    let temp = fixture();
    let dir = temp.path();
    compile_asm(
        dir,
        "x86_64-linux-gnu",
        "tiny",
        ".data\n.quad entry\n.fill 64,1,0\n.section .note.GNU-stack,\"\",@progbits\n",
    );
    stage(dir, "tiny");
    link(dir, false, &[]);
    assert!(std::fs::metadata(dir.join("out")).unwrap().len() < 1 << 20);
    std::fs::remove_file(dir.join("cache.relink-policy")).unwrap();
    stage(dir, "tiny");
    link(dir, false, &[]);
    assert!(!dir.join("cache.relink-policy").exists());
}

#[test]
fn surviving_old_advice_cannot_override_a_newly_prepared_cache() {
    let temp = fixture();
    let dir = temp.path();
    train(dir);
    stage(dir, "base");
    assert!(link(dir, false, &[]).contains("cache preparation deferred"));
    let advice = std::fs::read(dir.join("cache.relink-policy")).unwrap();
    let summary = std::fs::read(dir.join("cache.relink-policy.inputs")).unwrap();
    std::fs::remove_file(dir.join("cache.relink-policy.inputs")).unwrap();
    stage(dir, "resize");
    assert!(!link(dir, false, &[]).contains("cold execution"));
    // Model the advisory replacement failing after the real cache succeeded.
    std::fs::write(dir.join("cache.relink-policy"), advice).unwrap();
    std::fs::write(dir.join("cache.relink-policy.inputs"), summary).unwrap();
    let log = link(dir, false, &[]);
    assert!(log.contains("null-link"), "{log}");
}

#[test]
fn cold_summary_is_bound_to_the_output_of_that_invocation() {
    let temp = fixture();
    let dir = temp.path();
    train(dir);
    stage(dir, "base");
    assert!(link(dir, false, &[]).contains("cache preparation deferred"));
    stage(dir, "resize");
    link(dir, true, &[]);
    std::fs::copy(dir.join("reference"), dir.join("out")).unwrap();
    let log = link(dir, false, &[]);
    assert!(!log.contains("cold execution"), "{log}");
    fresh_equal(dir);
    assert!(link(dir, false, &[]).contains("null-link"));
}

#[test]
fn strong_early_evidence_still_charges_a_short_burst_and_rearms_fast_links() {
    let temp = fixture();
    let dir = temp.path();
    let scope = history(dir);
    let mut h = History {
        executable: scope.executable,
        arguments: scope.arguments,
        ..History::default()
    };
    for _ in 0..3 {
        h.observe(
            1 << 20,
            Cost {
                wall: 10_000_000,
                cpu: 10_000_000,
            },
            Cost {
                wall: 100_000_000,
                cpu: 100_000_000,
            },
            false,
            false,
        );
    }
    std::fs::write(dir.join("cache.relink-policy"), h.encode()).unwrap();
    stage(dir, "base");
    let cold = link(dir, false, &[]);
    assert!(cold.contains("cache preparation deferred"), "{cold}");
    assert!(history(dir).full_samples < 8);
    fresh_equal(dir);
    let recovery = link(dir, false, &[]);
    assert!(
        !recovery.contains("cache preparation deferred") && !recovery.contains("null-link"),
        "{recovery}"
    );
    assert_eq!(history(dir).full_samples, 0);
    assert_eq!(history(dir).outcomes, 1);
    assert!(link(dir, false, &[]).contains("null-link"));
    std::fs::copy(dir.join("local.o"), dir.join("input-0.o")).unwrap();
    let local = link(dir, false, &[]);
    assert!(local.contains("patch-link"), "{local}");
    fresh_equal(dir);
}
