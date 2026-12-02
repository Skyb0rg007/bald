#![cfg(target_os = "linux")]
//! GNU ld opens an indexed thin archive's member only when it extracts it:
//! a missing member nothing extracts is no error, and one that is extracted
//! fails as "error opening thin archive member", not as a malformed object.

use bald_test_support_base::bald_bfd_executable;
use std::process::Command;

#[test]
fn gnu_thin_archive_missing_member() {
    let dir = std::env::temp_dir().join(format!("bald-thin-missing-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let run = |program: &str, args: &[&str]| Command::new(program).current_dir(&dir).args(args).output().unwrap();
    std::fs::write(dir.join("gone.s"), ".globl gone\ngone: ret\n").unwrap();
    std::fs::write(dir.join("kept.s"), ".globl kept\nkept: ret\n").unwrap();
    std::fs::write(dir.join("a.s"), ".globl _start\n_start: call gone\n").unwrap();
    std::fs::write(dir.join("b.s"), ".globl _start\n_start: call kept\n").unwrap();
    for name in ["gone", "kept", "a", "b"] {
        assert!(run("as", &[&format!("{name}.s"), "-o", &format!("{name}.o")]).status.success());
    }
    assert!(run("ar", &["rcT", "thin.a", "gone.o", "kept.o"]).status.success());
    std::fs::remove_file(dir.join("gone.o")).unwrap();
    let link = |object: &str| {
        Command::new(bald_bfd_executable())
            .current_dir(&dir)
            .env("BALD_CACHE", "0")
            .args(["-flavor", "ld.bfd", object, "thin.a", "-o", "out"])
            .output()
            .unwrap()
    };
    let out = link("a.o");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success() && stderr.contains("error opening thin archive member"), "{stderr}");
    assert!(link("b.o").status.success());
}
