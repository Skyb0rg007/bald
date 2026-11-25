#![cfg(target_os = "linux")]
//! Mach-O `-dependency_info` records the output as `-o` named it, as
//! ld64.lld does; a link to `/dev/null` writes a temporary file and copies
//! it there, and that file's name is no output anyone asked for.

use bald_test_support_base::bald_executable;
use std::process::Command;

#[test]
fn macho_dependency_info_names_dev_null() {
    let dir = std::env::temp_dir().join(format!("bald-depinfo-null-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("a.s"), ".globl _f\n_f: ret\n").unwrap();
    let mc = Command::new("llvm-mc")
        .current_dir(&dir)
        .args(["-triple=arm64-apple-macos13", "-filetype=obj", "a.s", "-o", "a.o"])
        .status()
        .unwrap();
    assert!(mc.success());
    let out = Command::new(bald_executable())
        .current_dir(&dir)
        .env("BALD_CACHE", "0")
        .args(["-flavor", "darwin", "-arch", "arm64", "-platform_version", "macos", "13", "13", "-r", "a.o"])
        .args(["-o", "/dev/null", "-dependency_info", "dep.bin"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let bytes = std::fs::read(dir.join("dep.bin")).unwrap();
    assert!(bytes.windows(11).any(|w| w == b"\x40/dev/null\0"), "{}", String::from_utf8_lossy(&bytes));
}
