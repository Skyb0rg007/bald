#![cfg(target_os = "linux")]
//! GNU ld 2.44's LoongArch and SH back ends set `DF_STATIC_TLS` for an
//! initial-exec access in any position-independent output (`bfd_link_pic`),
//! a PIE included; other back ends set it only for shared libraries.

use bald_test_support_base::bald_bfd_executable;
use std::process::Command;

fn flags(triple: &str, source: &str, mode: &str) -> String {
    let dir = std::env::temp_dir().join(format!("bald-static-tls-{triple}-{mode}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("t.s"), source).unwrap();
    let status = Command::new("llvm-mc")
        .current_dir(&dir)
        .args([&format!("-triple={triple}"), "-filetype=obj", "t.s", "-o", "t.o"])
        .status()
        .unwrap();
    assert!(status.success());
    let out = Command::new(bald_bfd_executable())
        .current_dir(&dir)
        .env("BALD_CACHE", "0")
        .args(["-flavor", "ld.bfd", mode, "t.o", "-o", "out"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let readelf = Command::new("readelf").current_dir(&dir).args(["-dW", "out"]).output().unwrap();
    String::from_utf8(readelf.stdout).unwrap().lines().filter(|line| line.contains("(FLAGS)")).collect()
}

#[test]
fn gnu_loongarch_pie_initial_exec_sets_static_tls() {
    let source = ".text\n.globl _start\n_start:\npcalau12i $a0, %ie_pc_hi20(v)\nld.d $a0, $a0, %ie_pc_lo12(v)\nret\n.section .tbss,\"awT\",@nobits\nv: .space 8\n";
    assert!(flags("loongarch64-linux-gnu", source, "-pie").contains("STATIC_TLS"));
}

#[test]
fn gnu_x86_64_pie_initial_exec_sets_no_static_tls() {
    let source = ".text\n.globl _start\n_start:\nmovq v@GOTTPOFF(%rip), %rax\nret\n.section .tbss,\"awT\",@nobits\nv: .space 8\n";
    assert!(!flags("x86_64-linux-gnu", source, "-pie").contains("STATIC_TLS"));
}
