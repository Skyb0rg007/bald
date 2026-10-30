//! Whole-invocation cold routing must not strand or misassociate a cache.
use bald_relink_cost::{Cost, History};
use bald_test_support_incremental::{checked, compile_asm};
use std::path::Path;
use std::process::Command;

fn link(dir: &Path, cold: bool, extra: &[&str]) -> String {
    checked(link_command(dir, cold).args(extra))
}
fn link_command(dir: &Path, cold: bool) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_bald"));
    command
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
        ]);
    command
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
fn cold_records_null_and_lazy_data_proofs_then_recovers_structural_edits() {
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
    let advice = std::fs::read(dir.join("cache.relink-policy")).unwrap();
    let binding = history(dir).cold_inputs;
    let proof = std::fs::read(dir.join("cache.null")).unwrap();
    assert!(proof.len() < 65536, "null-only record must stay compact");
    assert_eq!(&proof[16..24], &0u64.to_le_bytes());
    for _ in 0..3 {
        assert!(link(dir, false, &[]).contains("null-link"));
    }
    let mut after_null = history(dir);
    assert_ne!(after_null.cold_inputs, binding);
    after_null.cold_inputs = binding;
    assert_eq!(
        after_null.encode(),
        advice,
        "null must change only the advisory binding"
    );
    let advice = std::fs::read(dir.join("cache.relink-policy")).unwrap();
    assert_eq!(before, std::fs::read(dir.join("cache")).unwrap());
    std::fs::copy(dir.join("local.o"), dir.join("input-0.o")).unwrap();
    let patch = link(dir, false, &[]);
    assert!(
        patch.contains("lazy data patch") && patch.contains("patch-link"),
        "{patch}"
    );
    assert_eq!(before, std::fs::read(dir.join("cache")).unwrap());
    assert_eq!(
        advice,
        std::fs::read(dir.join("cache.relink-policy")).unwrap()
    );
    fresh_equal(dir);
    std::fs::copy(dir.join("local-next.o"), dir.join("input-0.o")).unwrap();
    let patch = link(dir, false, &[]);
    assert!(patch.contains("patch-link"), "{patch}");
    fresh_equal(dir);
    stage(dir, "resize");
    assert!(!link(dir, false, &[]).contains("cold execution"));
    assert_eq!(
        (
            history(dir).samples,
            history(dir).full_samples,
            history(dir).outcomes
        ),
        (1, 0, 1)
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
    assert!(log.contains("lazy data patch"), "{log}");
    fresh_equal(dir);
    std::fs::copy(dir.join("local-next.o"), dir.join("input-0.o")).unwrap();
    assert!(link(dir, false, &[]).contains("patch-link"));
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
        assert_eq!(history(dir).skipped, damage == "localized");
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
    assert!(link(dir, false, &[]).contains("null-link"));
    std::fs::copy(dir.join("local.o"), dir.join("input-0.o")).unwrap();
    let recovery = link(dir, false, &[]);
    assert!(
        !recovery.contains("cache preparation deferred") && !recovery.contains("null-link"),
        "{recovery}"
    );
    assert!(recovery.contains("lazy data patch"));
    assert!(history(dir).skipped);
    assert!(link(dir, false, &[]).contains("null-link"));
    std::fs::copy(dir.join("local-next.o"), dir.join("input-0.o")).unwrap();
    let local = link(dir, false, &[]);
    assert!(local.contains("patch-link"), "{local}");
    fresh_equal(dir);
}

fn cold_fixture() -> tempfile::TempDir {
    let temp = fixture();
    let dir = temp.path();
    train(dir);
    stage(dir, "base");
    assert!(link(dir, false, &[]).contains("cache preparation deferred"));
    assert!(dir.join("cache.null").is_file());
    temp
}

#[test]
fn damaged_cold_proofs_and_restored_mtime_edits_recover_without_stale_reuse() {
    for damage in [
        "missing",
        "truncated",
        "checksum",
        "unsealed",
        "output",
        "input",
        "renamed",
    ] {
        let temp = cold_fixture();
        let dir = temp.path();
        let side = dir.join("cache.null");
        match damage {
            "missing" => std::fs::remove_file(side).unwrap(),
            "truncated" => std::fs::write(side, b"short").unwrap(),
            "checksum" | "unsealed" => {
                let mut data = std::fs::read(&side).unwrap();
                if damage == "checksum" {
                    *data.last_mut().unwrap() ^= 1;
                } else {
                    data[160] = 0;
                }
                std::fs::write(side, data).unwrap();
            }
            "input" | "output" => {
                let path = dir.join(if damage == "input" {
                    "input-0.o"
                } else {
                    "out"
                });
                let old = std::fs::metadata(&path).unwrap().modified().unwrap();
                if damage == "input" {
                    std::fs::copy(dir.join("local.o"), &path).unwrap();
                } else {
                    let mut data = std::fs::read(&path).unwrap();
                    *data.last_mut().unwrap() ^= 1;
                    std::fs::write(&path, data).unwrap();
                }
                std::fs::File::open(path)
                    .unwrap()
                    .set_modified(old)
                    .unwrap();
            }
            _ => {
                std::fs::copy(dir.join("out"), dir.join("new")).unwrap();
                std::fs::rename(dir.join("new"), dir.join("out")).unwrap();
            }
        }
        let log = link(dir, false, &[]);
        assert!(
            !log.contains("null-link") && !log.contains("cold execution"),
            "{damage}: {log}"
        );
        fresh_equal(dir);
        let next = link(dir, false, &[]);
        assert!(
            next.contains("null-link"),
            "{damage}: first {log} next {next}"
        );
    }
}

#[test]
fn unavailable_cold_proof_publication_leaves_a_successful_link_and_normal_recovery() {
    let temp = fixture();
    let dir = temp.path();
    train(dir);
    std::fs::create_dir(dir.join("cache.null")).unwrap();
    stage(dir, "base");
    assert!(link(dir, false, &[]).contains("cache preparation deferred"));
    fresh_equal(dir);
    let log = link(dir, false, &[]);
    assert!(
        !log.contains("null-link") && !log.contains("cold execution"),
        "{log}"
    );
    fresh_equal(dir);
}

#[test]
fn copied_cold_proofs_cannot_cross_cache_namespaces() {
    let temp = cold_fixture();
    let dir = temp.path();
    for suffix in ["", ".null", ".relink-policy", ".relink-policy.inputs"] {
        std::fs::copy(
            dir.join(format!("cache{suffix}")),
            dir.join(format!("other{suffix}")),
        )
        .unwrap();
    }
    let log = checked(link_command(dir, false).env("BALD_CACHE", "other"));
    assert!(
        !log.contains("null-link") && !log.contains("cold execution"),
        "{log}"
    );
    fresh_equal(dir);
}

#[cfg(unix)]
#[test]
fn cold_null_prefilter_preserves_namespace_rejection_for_symlink_inputs() {
    let temp = cold_fixture();
    let dir = temp.path();
    std::fs::hard_link(dir.join("input-0.o"), dir.join("cache.alias.o")).unwrap();
    std::fs::remove_file(dir.join("input-0.o")).unwrap();
    std::os::unix::fs::symlink("cache.alias.o", dir.join("input-0.o")).unwrap();
    let result = link_command(dir, false).output().unwrap();
    assert!(!result.status.success());
    let log = String::from_utf8_lossy(&result.stderr);
    assert!(log.contains("cache") && !log.contains("null-link"), "{log}");
}

#[test]
fn cold_null_replays_warnings_and_honors_changed_diagnostic_arguments() {
    let temp = fixture();
    let dir = temp.path();
    compile_asm(
        dir,
        "x86_64-linux-gnu",
        "entry",
        ".text\n.globl entry\nentry: ret\n.section .gnu.warning.entry\n.asciz \"cold null warning\"\n.section .note.GNU-stack,\"\",@progbits\n",
    );
    // Introduce a warning in this cold generation; old warnings conservatively
    // prevent policy selection, but this one must still be replayed afterwards.
    train(dir);
    stage(dir, "base");
    let cold = link(dir, false, &[]);
    assert!(
        cold.contains("cache preparation deferred") && cold.contains("cold null warning"),
        "{cold}"
    );
    let null = link(dir, false, &[]);
    assert!(
        null.contains("null-link") && null.contains("cold null warning"),
        "{null}"
    );
    let result = link_command(dir, false)
        .arg("--fatal-warnings")
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("cold null warning"));
}

#[cfg(unix)]
#[test]
fn forked_cold_publication_and_repeated_nulls_keep_the_content_seal() {
    let temp = fixture();
    let dir = temp.path();
    train(dir);
    stage(dir, "base");
    let original = link_command(dir, false);
    let forked = || {
        checked(
            Command::new(env!("CARGO_BIN_EXE_bald"))
                .current_dir(dir)
                .env("BALD_CACHE", "cache")
                .args(original.get_args().filter(|arg| *arg != "--no-fork")),
        )
    };
    let cold = forked();
    assert!(cold.contains("cache preparation deferred"), "{cold}");
    // Forked mode releases the caller and closes its diagnostics before cache
    // teardown. Wait for the atomic publication rather than racing that child.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while (!dir.join("cache.null").is_file() || !dir.join("cache.null.layout").is_file())
        && std::time::Instant::now() < deadline
    {
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    assert!(dir.join("cache.null").is_file());
    assert!(dir.join("cache.null.layout").is_file());
    for _ in 0..3 {
        let log = forked();
        assert!(log.contains("null-link"), "{log}");
        assert_ne!(std::fs::read(dir.join("cache.null")).unwrap()[160], 0);
    }
    std::fs::copy(dir.join("local.o"), dir.join("input-0.o")).unwrap();
    let patch = forked();
    assert!(patch.contains("lazy data patch"), "{patch}");
    fresh_equal(dir);
}

#[test]
fn disabled_cache_and_input_reports_do_not_reuse_the_cold_proof() {
    for disabled in [true, false] {
        let temp = cold_fixture();
        let dir = temp.path();
        let before = std::fs::read(dir.join("cache.null")).unwrap();
        let mut command = link_command(dir, false);
        if disabled {
            command.env("BALD_CACHE", "0");
        } else {
            command.arg("--dependency-file=dependencies");
        }
        let log = checked(&mut command);
        assert!(
            !log.contains("null-link") && !log.contains("cold execution"),
            "{log}"
        );
        assert_eq!(before, std::fs::read(dir.join("cache.null")).unwrap());
        if !disabled {
            assert!(
                std::fs::read_to_string(dir.join("dependencies"))
                    .unwrap()
                    .contains("input-0.o")
            );
        }
        fresh_equal(dir);
    }
}

#[test]
fn cold_layout_maps_recover_once_without_selecting_an_incomplete_artifact_cache() {
    let extra = &["--Map=layout.map"];
    let temp = fixture_with(extra);
    let dir = temp.path();
    train(dir);
    stage(dir, "base");
    let cold = link(dir, false, extra);
    assert!(cold.contains("cache preparation deferred"), "{cold}");
    let recovery = link(dir, false, extra);
    assert!(!recovery.contains("null-link"), "{recovery}");
    let null = link(dir, false, extra);
    assert!(null.contains("null-link"), "{null}");
    assert!(
        std::fs::read_to_string(dir.join("layout.map"))
            .unwrap()
            .contains("input-0.o")
    );
    fresh_equal(dir);
}

#[test]
fn cold_null_recreates_the_complete_dependency_report() {
    let extra = &["--dependency-file=dependencies"];
    let temp = fixture_with(extra);
    let dir = temp.path();
    train(dir);
    stage(dir, "base");
    assert!(link(dir, false, extra).contains("cache preparation deferred"));
    for _ in 0..2 {
        std::fs::remove_file(dir.join("dependencies")).unwrap();
        let null = link(dir, false, extra);
        assert!(null.contains("null-link"), "{null}");
        let report = std::fs::read_to_string(dir.join("dependencies")).unwrap();
        assert!(report.contains("entry.o"), "{report}");
        for index in 0..129 {
            assert!(report.contains(&format!("input-{index}.o")), "{report}");
        }
    }
    fresh_equal(dir);
}

#[test]
fn missing_corrupt_or_wrong_generation_lazy_layout_recovers_once() {
    for damage in ["missing", "truncated", "checksum", "generation"] {
        let temp = cold_fixture();
        let dir = temp.path();
        let path = dir.join("cache.null.layout");
        assert!(path.is_file());
        match damage {
            "missing" => std::fs::remove_file(path).unwrap(),
            "truncated" => std::fs::write(path, b"short").unwrap(),
            _ => {
                let mut data = std::fs::read(&path).unwrap();
                if damage == "generation" {
                    data[8] ^= 1;
                } else {
                    *data.last_mut().unwrap() ^= 1;
                }
                std::fs::write(path, data).unwrap();
            }
        }
        std::fs::copy(dir.join("local.o"), dir.join("input-0.o")).unwrap();
        let recovery = link(dir, false, &[]);
        assert!(
            !recovery.contains("patch-link") && !recovery.contains("null-link"),
            "{damage}: {recovery}"
        );
        fresh_equal(dir);
        let null = link(dir, false, &[]);
        assert!(null.contains("null-link"), "{damage}: {null}");
    }
}

#[test]
fn lazy_data_patch_rejects_changed_relocations_and_preserves_applied_windows() {
    let temp = cold_fixture();
    let dir = temp.path();
    for variant in ["local", "local-next", "base", "local"] {
        std::fs::copy(dir.join(format!("{variant}.o")), dir.join("input-0.o")).unwrap();
        let patch = link(dir, false, &[]);
        assert!(patch.contains("lazy data patch"), "{patch}");
        fresh_equal(dir);
        assert!(link(dir, false, &[]).contains("null-link"));
    }
    // RELA's explicit addend supplies the complete applied word. Its raw
    // source bytes can differ, but must never overwrite the relocated output.
    let path = dir.join("input-0.o");
    let mut data = std::fs::read(&path).unwrap();
    let view = bald_elf64_view::Elf64View::parse(&data).unwrap();
    let section = view
        .sections()
        .find(|s| view.section_name(*s) == Some(b".data"))
        .unwrap();
    let start = section.file_range(data.len()).unwrap().start;
    data[start..start + 8].fill(0x7f);
    std::fs::write(path, data).unwrap();
    let patch = link(dir, false, &[]);
    assert!(patch.contains("lazy data patch"), "{patch}");
    fresh_equal(dir);
    assert!(link(dir, false, &[]).contains("null-link"));
    compile_asm(
        dir,
        "x86_64-linux-gnu",
        "relocation",
        ".data\n.quad entry+1\n.fill 32,1,0\n.fill 16384,1,3\n.section .note.GNU-stack,\"\",@progbits\n",
    );
    std::fs::copy(dir.join("relocation.o"), dir.join("input-0.o")).unwrap();
    let recovery = link(dir, false, &[]);
    assert!(
        !recovery.contains("patch-link") && !recovery.contains("null-link"),
        "{recovery}"
    );
    fresh_equal(dir);
    assert!(link(dir, false, &[]).contains("null-link"));
}

#[test]
fn lazy_data_patch_retains_full_recovery_for_content_build_ids() {
    let extra = &["--build-id=sha1"];
    let temp = fixture_with(extra);
    let dir = temp.path();
    train(dir);
    stage(dir, "base");
    assert!(link(dir, false, extra).contains("cache preparation deferred"));
    assert!(!dir.join("cache.null.layout").exists());
    std::fs::copy(dir.join("local.o"), dir.join("input-0.o")).unwrap();
    let recovery = link(dir, false, extra);
    assert!(
        !recovery.contains("patch-link") && !recovery.contains("null-link"),
        "{recovery}"
    );
    link(dir, true, extra);
    assert_eq!(
        std::fs::read(dir.join("out")).unwrap(),
        std::fs::read(dir.join("reference")).unwrap()
    );
    assert!(link(dir, false, extra).contains("null-link"));
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn a_lazy_data_edit_changes_the_running_program_without_replacing_its_code() {
    let temp = fixture();
    let dir = temp.path();
    let source = |value| {
        format!(
            ".text\n.globl entry\nentry: mov value(%rip),%edi; mov $60,%eax; syscall\n.data\n.globl value\nvalue: .long {value}\n.section .debug_blob,\"\",@progbits\n.fill 8192,1,7\n.section .note.GNU-stack,\"\",@progbits\n"
        )
    };
    compile_asm(dir, "x86_64-linux-gnu", "entry", &source(7));
    link(dir, false, &[]);
    train(dir);
    stage(dir, "base");
    assert!(link(dir, false, &[]).contains("cache preparation deferred"));
    assert_eq!(
        Command::new(dir.join("out")).status().unwrap().code(),
        Some(7)
    );
    compile_asm(dir, "x86_64-linux-gnu", "entry", &source(9));
    let patch = link(dir, false, &[]);
    assert!(patch.contains("lazy data patch"), "{patch}");
    assert_eq!(
        Command::new(dir.join("out")).status().unwrap().code(),
        Some(9)
    );
    fresh_equal(dir);
    assert!(link(dir, false, &[]).contains("null-link"));
}

#[test]
fn lazy_data_patch_does_not_reuse_layout_when_zero_data_can_become_bss() {
    let extra = &["--zero-to-bss"];
    let temp = fixture_with(extra);
    let dir = temp.path();
    let source = |value| {
        format!(
            ".text\n.globl entry\nentry: ret\n.data\n.quad {value}\n.section .note.GNU-stack,\"\",@progbits\n"
        )
    };
    compile_asm(dir, "x86_64-linux-gnu", "entry", &source(1));
    link(dir, false, extra);
    train(dir);
    stage(dir, "base");
    assert!(link(dir, false, extra).contains("cache preparation deferred"));
    assert!(!dir.join("cache.null.layout").exists());
    compile_asm(dir, "x86_64-linux-gnu", "entry", &source(0));
    let recovery = link(dir, false, extra);
    assert!(!recovery.contains("lazy data patch"), "{recovery}");
    link(dir, true, extra);
    assert_eq!(
        std::fs::read(dir.join("out")).unwrap(),
        std::fs::read(dir.join("reference")).unwrap()
    );
    assert!(link(dir, false, extra).contains("null-link"));
}

#[test]
fn lazy_data_patch_keeps_every_supported_rela_field_and_copies_its_raw_gaps() {
    let temp = fixture();
    let dir = temp.path();
    train(dir);
    stage(dir, "base");
    compile_asm(
        dir,
        "x86_64-linux-gnu",
        "fields",
        ".data\n.quad entry\n.quad entry-.\n.long entry\n.long entry-.\n.long 0\n.reloc .-4,R_X86_64_32S,entry\n.fill 64,1,7\n.section .note.GNU-stack,\"\",@progbits\n",
    );
    let path = dir.join("input-0.o");
    std::fs::copy(dir.join("fields.o"), &path).unwrap();
    let cold = link(dir, false, &[]);
    assert!(cold.contains("cache preparation deferred"), "{cold}");
    let mut data = std::fs::read(&path).unwrap();
    let view = bald_elf64_view::Elf64View::parse(&data).unwrap();
    let section = view
        .sections()
        .find(|s| view.section_name(*s) == Some(b".data"))
        .unwrap();
    let start = section.file_range(data.len()).unwrap().start;
    data[start..start + 28].fill(0x7f);
    data[start + 28..start + 92].fill(8);
    std::fs::write(path, data).unwrap();
    let patch = link(dir, false, &[]);
    assert!(patch.contains("lazy data patch"), "{patch}");
    fresh_equal(dir);
    assert!(link(dir, false, &[]).contains("null-link"));
}
