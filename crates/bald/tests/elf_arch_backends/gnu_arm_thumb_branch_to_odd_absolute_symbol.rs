#![cfg(target_os = "linux")]
//! A Thumb BL to an absolute symbol with the Thumb bit set (a script's
//! `extFunc = 0x1000 + 1`). A Thumb-only (M-profile) CPU has no ARM state
//! and no BLX: GNU ld keeps a BL to 0x1000. On A-profile GNU ld calls it with
//! BLX, to 0x2000 for 0x2001: the ARM address, not that plus three.

use bald_test_support_base::bald_bfd_executable;
use std::process::Command;

fn call(dir: &std::path::Path, triple: &str, source: &str, defsym: &str) -> String {
    std::fs::write(dir.join("t.s"), source).unwrap();
    let mut mc = Command::new("llvm-mc");
    mc.current_dir(dir).args([&format!("-triple={triple}"), "-filetype=obj", "t.s", "-o", "t.o"]);
    assert!(mc.status().unwrap().success());
    let out = Command::new(bald_bfd_executable())
        .current_dir(dir)
        .env("BALD_CACHE", "0")
        .args(["-flavor", "ld.bfd", "--defsym", defsym, "-e", "f", "t.o", "-o", "out"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let text =
        String::from_utf8(Command::new("llvm-objdump").current_dir(dir).args(["-d", "out"]).output().unwrap().stdout)
            .unwrap();
    text.lines().find(|line| line.contains("\tbl")).expect(&text).to_string()
}

#[test]
fn gnu_arm_thumb_branch_to_odd_absolute_symbol() {
    let dir = std::env::temp_dir().join(format!("bald-thumb-abs-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let body = "\t.syntax unified\n\t.text\n\t.thumb\n\t.globl f\n\t.thumb_func\n\t.p2align 2\nf:\n\tbl ext\n\tbx lr\n";
    let m = call(
        &dir,
        "thumbv7m-linux-gnueabi",
        &format!("\t.cpu cortex-m3\n\t.eabi_attribute 6, 10\n\t.eabi_attribute 7, 77\n{body}"),
        "ext=0x1001",
    );
    assert!(m.contains("\tbl\t0x1000"), "{m}");
    let a = call(
        &dir,
        "thumbv7a-linux-gnueabi",
        &format!("\t.cpu cortex-a8\n\t.eabi_attribute 6, 10\n\t.eabi_attribute 7, 65\n{body}"),
        "ext=0x2001",
    );
    assert!(a.contains("\tblx\t0x2000"), "{a}");
}
