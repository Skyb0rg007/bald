//! Input atom identity is not an output address-plan dependency.
use std::path::Path;
use std::process::Command;
fn checked(cmd: &mut Command) -> String {
    let output = cmd.env("DEBUGINFOD_URLS", "").output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stderr).unwrap()
}
fn link(dir: &Path, arm: bool, fresh: bool) -> String {
    checked(
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .current_dir(dir)
            .args([
                "--no-fork",
                "--threads=1",
                "--stats",
                "-static",
                "-order_file",
                "order",
                "-arch",
                if arm { "arm64" } else { "x86_64" },
                "-e",
                "_entry",
                "-no_uuid",
                "-no_adhoc_codesign",
                "input.o",
                "-o",
                if fresh { "scratch/out" } else { "out" },
            ])
            .env(
                "BALD_CACHE",
                if fresh {
                    "0".into()
                } else {
                    dir.join("cache").into_os_string()
                },
            ),
    )
}
fn run(arm: bool) {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    std::fs::create_dir(dir.join("scratch")).unwrap();
    std::fs::write(dir.join("order"), "_entry\n").unwrap();
    for (step, split) in [false, true, false].into_iter().enumerate() {
        std::fs::write(
            dir.join("input.s"),
            format!(
                ".text\n.globl _entry\n_entry: ret\n{}ret\n.subsections_via_symbols\n",
                if split {
                    ".globl _marker\n_marker:\n"
                } else {
                    ""
                }
            ),
        )
        .unwrap();
        checked(Command::new("clang").current_dir(dir).args([
            "-target",
            if arm {
                "arm64-apple-macos11"
            } else {
                "x86_64-apple-macos11"
            },
            "-c",
            "input.s",
            "-o",
            "input.o",
        ]));
        if step > 0 {
            std::fs::remove_file(dir.join("out")).unwrap();
        }
        let log = link(dir, arm, false);
        if step > 0 {
            assert!(
                log.contains("incremental layout: reused 1 groups, rebuilt 0 groups"),
                "arm={arm}: {log}"
            );
        }
        link(dir, arm, true);
        assert_eq!(
            std::fs::read(dir.join("out")).unwrap(),
            std::fs::read(dir.join("scratch/out")).unwrap()
        );
    }
}
#[test]
fn x86_atom_split_preserves_layout_plan() {
    run(false);
}
#[test]
fn arm_atom_split_preserves_layout_plan() {
    run(true);
}
