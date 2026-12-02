#![cfg(target_os = "linux")]
//! GNU ld relaxes a local R_ARM_TLS_CALL to `mov r0, r0` (0xe1a00000),
//! which every ARM core runs; the ARMv6K NOP hint (0xe320f000) means
//! `msr CPSR_, #0` to a pre-v6K core.

use bald_test_support_base::bald_bfd_executable;
use std::process::Command;

#[test]
fn gnu_arm_tls_call_relaxes_to_mov() {
    let dir = std::env::temp_dir().join(format!("bald-arm-tlscall-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("t.s"),
        "\t.arm\n\t.text\n\t.globl _start\n_start:\n\tldr r0, 1f\n\tbl tv(tlscall)\n\tbx lr\n1:\t.word tv(tlsdesc)\n\
         \t.section .tbss,\"awT\",%nobits\ntv: .space 4\n",
    )
    .unwrap();
    let mc = Command::new("llvm-mc")
        .current_dir(&dir)
        .args(["-triple=armv5te-linux-gnueabi", "-filetype=obj", "t.s", "-o", "t.o"])
        .status()
        .unwrap();
    assert!(mc.success());
    let out = Command::new(bald_bfd_executable())
        .current_dir(&dir)
        .env("BALD_CACHE", "0")
        .args(["-flavor", "ld.bfd", "t.o", "-o", "out"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let image = std::fs::read(dir.join("out")).unwrap();
    // The call is the second instruction of _start, the entry point.
    let entry = u32::from_le_bytes(image[0x18..0x1c].try_into().unwrap());
    let text = Command::new("llvm-objdump").current_dir(&dir).args(["-d", "out"]).output().unwrap();
    let text = String::from_utf8(text.stdout).unwrap();
    let call = text.lines().find(|line| line.trim_start().starts_with(&format!("{:x}:", entry + 4))).expect(&text);
    assert!(call.contains("e1a00000"), "{call}");
}
