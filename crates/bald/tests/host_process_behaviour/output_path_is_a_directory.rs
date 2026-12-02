#![cfg(target_os = "linux")]
//! `-o` naming a directory is the environment's refusal, as GNU ld's
//! "cannot open output file DIR: Is a directory" is, not an internal error.

use bald_test_support_base::bald_executable;
use std::process::Command;

#[test]
fn output_path_is_a_directory_is_an_environment_error() {
    let dir = std::env::temp_dir().join(format!("bald-output-dir-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("dd")).unwrap();
    std::fs::write(dir.join("a.s"), ".globl _start\n_start: ret\n").unwrap();
    assert!(Command::new("as").current_dir(&dir).args(["a.s", "-o", "a.o"]).status().unwrap().success());
    for extra in [&[][..], &["-shared"], &["-r"]] {
        let out = Command::new(bald_executable())
            .current_dir(&dir)
            .env("BALD_CACHE", "0")
            .args(["-flavor", "ld.bfd"])
            .args(extra)
            .args(["a.o", "-o", "dd"])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success() && stderr.contains("error[environment]: cannot open output file dd: Is a directory"),
            "{extra:?}: {stderr}"
        );
    }
}
