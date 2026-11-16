#![cfg(target_os = "linux")]
//! In `--as-needed --start-group liba.a libb.so libc.a --end-group`, GNU ld
//! keeps `libb.so` on the group's second pass, once a member of `libc.a`
//! references it, and a third pass extracts the member of `liba.a` that its
//! references need. bald replayed the kept library's references at its first
//! read, so the second pass seemed to add no undefined name, the third pass
//! was skipped, and the link failed: "libb.so: undefined reference to `g4'".
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use std::process::Command;

const STACK: &str = ".section .note.GNU-stack,\"\",@progbits\n";

#[test]
fn a_library_kept_on_a_later_group_pass_extracts_from_an_earlier_archive() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let start = t.obj(
        "start.s",
        &format!(".text\n.globl _start\n_start:\n  call g0\n  mov %eax, %edi\n  mov $60, %eax\n  syscall\n{STACK}"),
        &[],
    );
    let g4 = t.obj("g4.s", &format!(".text\n.globl g4\n.type g4,@function\ng4:\n  mov $7, %eax\n  ret\n{STACK}"), &[]);
    let g0 = t.obj("g0.s", &format!(".text\n.globl g0\n.type g0,@function\ng0:\n  jmp g2@PLT\n{STACK}"), &[]);
    let g2 = t.obj("g2.s", &format!(".text\n.globl g2\n.type g2,@function\ng2:\n  jmp g4@PLT\n{STACK}"), &[]);
    let (first, last) = (t.path("liba.a"), t.path("libc.a"));
    output_ok(Command::new("ar").arg("rcs").arg(&first).arg(&g4), "ar");
    output_ok(Command::new("ar").arg("rcs").arg(&last).arg(&g0), "ar");
    let library = t.path("libb.so");
    output_ok(
        Command::new(bald_executable())
            .args(["--personality=gnu", "-shared", "-soname", "libb.so", "-o"])
            .arg(&library)
            .arg(&g2),
        "bald -shared",
    );
    let exe = t.path("out");
    output_ok(
        Command::new(bald_executable())
            .args(["--personality=gnu", "-dynamic-linker", "/lib64/ld-linux-x86-64.so.2", "-o"])
            .arg(&exe)
            .arg(&start)
            .args(["--as-needed", "--start-group"])
            .args([&first, &library, &last])
            .arg("--end-group"),
        "bald",
    );
    let status = Command::new(&exe).env("LD_LIBRARY_PATH", t.dir.path()).status().unwrap();
    assert_eq!(status.code(), Some(7));
}
