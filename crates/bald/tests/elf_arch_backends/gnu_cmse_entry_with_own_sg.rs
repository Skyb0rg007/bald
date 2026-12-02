#![cfg(target_os = "linux")]
//! ARMv8-M security extensions: an entry function whose special
//! `__acle_se_` symbol is not at its own address (it may start with its own
//! SG) gets no veneer, and GNU ld 2.44's `cmse_scan` passes over it rather
//! than refuse the link.

use bald_test_support_base::bald_bfd_executable;
use std::process::Command;

const SOURCE: &str = "\t.arch armv8-m.main\n\t.eabi_attribute 6, 17\n\t.syntax unified\n\t.thumb\n\t.text\n\t.align 2\n\t.global __acle_se_entry_fct\n\t.global entry_fct\n\t.thumb_func\n\t.type __acle_se_entry_fct, %function\n\t.thumb_func\n\t.type entry_fct, %function\n__acle_se_entry_fct:\n\tnop\nentry_fct:\n\tnop\n\tbx lr\n\t.size entry_fct, .-entry_fct\n\t.size __acle_se_entry_fct, .-__acle_se_entry_fct\n\t.global _start\n\t.thumb_func\n_start:\tb _start\n";

#[test]
fn gnu_cmse_entry_at_a_different_address_is_skipped() {
    let dir = std::env::temp_dir().join(format!("bald-cmse-skip-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("c.s"), SOURCE).unwrap();
    let mc = Command::new("llvm-mc")
        .current_dir(&dir)
        .args(["-triple=thumbv8m.main-none-eabi", "-filetype=obj", "c.s", "-o", "c.o"])
        .status()
        .unwrap();
    assert!(mc.success());
    let out = Command::new(bald_bfd_executable())
        .current_dir(&dir)
        .env("BALD_CACHE", "0")
        .args(["-flavor", "ld.bfd", "-Ttext=0x8000", "--section-start", ".gnu.sgstubs=0x20000", "c.o", "-o", "out"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}
