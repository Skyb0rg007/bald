#![cfg(all(target_os = "linux", target_env = "gnu"))]
use bald_lto_assembly::{Publication, register};
use std::path::PathBuf;

#[test]
fn exit_hook_child() {
    let Some(root) = std::env::var_os("BALD_ASM_TEST_ROOT") else {
        return;
    };
    let root = PathBuf::from(root);
    let case = std::env::var("BALD_ASM_TEST_CASE").unwrap();
    let files =
        vec![(root.join("staging/new.s"), root.join("old.s")), (root.join("staging/second.s"), root.join("second.s"))];
    let completion = register(Publication {
        directory: root.join("staging"),
        files,
        sidecars: Some((root.join("staging/stages"), root.join("output"))),
    })
    .unwrap()
    .unwrap();
    if case == "cancel" {
        drop(completion);
    }
    std::process::exit(if case == "failure" { 17 } else { 0 });
}

#[test]
fn status_aware_publication_preserves_outputs_on_every_failure() {
    for case in ["success", "failure", "missing", "invalid-target", "cancel"] {
        let root = tempfile::tempdir().unwrap();
        let staging = root.path().join("staging");
        std::fs::create_dir(&staging).unwrap();
        std::fs::write(root.path().join("old.s"), b"old").unwrap();
        std::fs::write(root.path().join("output.0.0.preopt.bc"), b"old stage").unwrap();
        if case != "missing" {
            std::fs::write(staging.join("new.s"), b"new").unwrap();
            std::fs::write(staging.join("second.s"), b"new2").unwrap();
            std::fs::write(staging.join("stages.0.0.preopt.bc"), b"new stage").unwrap();
        }
        if case == "invalid-target" {
            std::fs::create_dir(root.path().join("second.s")).unwrap();
        } else {
            std::fs::write(root.path().join("second.s"), b"old2").unwrap();
        }
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "exit_hook_child", "--nocapture"])
            .env("BALD_ASM_TEST_ROOT", root.path())
            .env("BALD_ASM_TEST_CASE", case)
            .output()
            .unwrap()
            .status;
        assert_eq!(
            status.code(),
            Some(match case {
                "success" | "cancel" => 0,
                "failure" => 17,
                _ => 1,
            }),
            "{case}"
        );
        assert_eq!(std::fs::read(root.path().join("old.s")).unwrap(), if case == "success" { b"new" } else { b"old" });
        if case != "invalid-target" {
            assert_eq!(
                std::fs::read(root.path().join("second.s")).unwrap(),
                if case == "success" { b"new2" } else { b"old2" }
            );
        }
        assert_eq!(
            std::fs::read(root.path().join("output.0.0.preopt.bc")).unwrap(),
            if case == "success" { b"new stage" } else { b"old stage" }
        );
        assert!(!staging.exists(), "{case}");
    }
}
