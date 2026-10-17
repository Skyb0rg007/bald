//! A direct branch does not consume its callee's independently allocated GOT slot.
use std::path::Path;
use std::process::Command;
fn checked(cmd: &mut Command) -> String {
    let out = cmd.env("DEBUGINFOD_URLS", "").output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stderr).unwrap()
}
fn compile(dir: &Path, arm: bool, name: &str, body: &str) {
    std::fs::write(dir.join(format!("{name}.s")), body).unwrap();
    checked(Command::new("clang").current_dir(dir).args([
        "-target",
        if arm {
            "arm64-apple-macos11"
        } else {
            "x86_64-apple-macos11"
        },
        "-c",
        &format!("{name}.s"),
        "-o",
        &format!("{name}.o"),
    ]));
}
fn link(dir: &Path, arm: bool, fresh: bool) -> String {
    checked(
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .current_dir(dir)
            .args([
                "--no-fork",
                "--threads=1",
                "--incremental",
                "--stats",
                "-arch",
                if arm { "arm64" } else { "x86_64" },
                "-static",
                "-e",
                "_fixed",
                "-no_uuid",
                "-no_adhoc_codesign",
                "fixed.o",
                "target.o",
                "edit.o",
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
    compile(
        dir,
        arm,
        "fixed",
        if arm {
            ".text\n.globl _fixed\n_fixed: bl _target\nret\n"
        } else {
            ".text\n.globl _fixed\n_fixed: callq _target\nret\n"
        },
    );
    compile(dir, arm, "target", ".text\n.globl _target\n_target: ret\n");
    for (step, got) in [false, true, false].into_iter().enumerate() {
        let body = if !got {
            "ret\n"
        } else if arm {
            "adrp x0, _target@GOTPAGE\nldr x0, [x0, _target@GOTPAGEOFF]\nret\n"
        } else {
            "movq _target@GOTPCREL(%rip), %rax\nret\n"
        };
        compile(
            dir,
            arm,
            "edit",
            &format!(".text\n.globl _edit\n_edit: {body}"),
        );
        if step > 0 {
            std::fs::remove_file(dir.join("out")).unwrap();
        }
        let log = link(dir, arm, false);
        if step > 0 {
            let hits: usize = log
                .lines()
                .filter_map(|l| l.split(" bytes; ").nth(1))
                .filter_map(|v| v.split_whitespace().next()?.parse::<usize>().ok())
                .sum();
            assert!(hits >= 1, "arm={arm}: {log}");
        }
        link(dir, arm, true);
        assert_eq!(
            std::fs::read(dir.join("out")).unwrap(),
            std::fs::read(dir.join("scratch/out")).unwrap()
        );
    }
}
#[test]
fn x86_direct_branches_ignore_new_local_got_slots() {
    run(false);
}
#[test]
fn arm_direct_branches_ignore_new_local_got_slots() {
    run(true);
}
