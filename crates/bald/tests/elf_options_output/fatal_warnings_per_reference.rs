#![cfg(target_os = "linux")]
//! `--fatal-warnings` as each reference reports it: GNU ld 2.44 prints the
//! warning as a warning and fails, ld.lld 23 prints it as an error, wherever
//! the option stands; neither adds a summary line. ld.lld calls an unknown
//! `-z` keyword an "unknown -z value", GNU ld says it is ignored.
use bald_test_support_base::bald_executable;
use std::process::Command;

#[test]
fn fatal_warnings_and_unknown_z_follow_each_reference() {
    let dir = std::env::temp_dir().join(format!("bald-fatal-warnings-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("w.s"), ".globl _start\n_start: ret\n.section .note.GNU-stack,\"\",@progbits\n").unwrap();
    assert!(Command::new("as").current_dir(&dir).args(["w.s", "-o", "w.o"]).status().unwrap().success());
    let run = |args: &[&str]| {
        let out = Command::new(bald_executable()).env("BALD_CACHE", "0").current_dir(&dir).args(args).output().unwrap();
        (out.status.success(), String::from_utf8(out.stderr).unwrap())
    };
    let (ok, stderr) = run(&["--personality=gnu", "--fatal-warnings", "-z", "foo", "w.o", "-o", "out"]);
    assert!(!ok);
    assert_eq!(stderr, "bald: warning: -z foo ignored\n");
    for args in [&["-z", "foo", "--fatal-warnings"][..], &["--fatal-warnings", "-z", "foo"][..]] {
        let (ok, stderr) = run(&[&["--personality=lld"][..], args, &["w.o", "-o", "out"]].concat());
        assert!(!ok, "{args:?}");
        assert_eq!(stderr, "bald: error: unknown -z value: foo\n", "{args:?}");
    }
    let (ok, stderr) = run(&["--personality=lld", "-z", "foo", "w.o", "-o", "out"]);
    assert!(ok);
    assert_eq!(stderr, "bald: warning: unknown -z value: foo\n");
    let _ = std::fs::remove_dir_all(&dir);
}
