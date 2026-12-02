#![cfg(target_os = "linux")]
//! `--branch-to-branch` (on at LLD's `-O2`) retargets a call to a function
//! that only jumps on, here to a shared library's `g`. In an executable,
//! bald took the import's value, 0, as that target and wrote `call 0`.
use bald_test_support_base::bald_bfd_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use std::process::Command;

#[test]
fn a_tail_jump_to_an_import_is_followed_through_its_plt() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let lib = t.obj("lib.s", ".text\n.globl g\n.type g,@function\ng:\n  lea 41(%rdi), %eax\n  ret\n", &["-fPIC"]);
    let library = t.path("libg.so");
    output_ok(
        Command::new(bald_bfd_executable())
            .args(["-flavor", "ld.lld", "-shared", "-soname", "libg.so", "-o"])
            .arg(&library)
            .arg(&lib),
        "bald -shared",
    );
    let main = t.obj(
        "m.s",
        ".text\n.globl _start\n_start:\n  mov $1, %edi\n  call wrap\n  mov %eax, %edi\n  mov $60, %eax\n  syscall\n\
         .globl wrap\n.type wrap,@function\nwrap:\n  jmp g@PLT\n",
        &[],
    );
    for (pie, args) in [("pie", &["-pie", "-O2"][..]), ("nopie", &["-no-pie", "--branch-to-branch"])] {
        let exe = t.path(pie);
        output_ok(
            Command::new(bald_bfd_executable())
                .env("BALD_CACHE", "0")
                .args(["-flavor", "ld.lld", "-dynamic-linker", "/lib64/ld-linux-x86-64.so.2"])
                .args(args)
                .arg(&main)
                .arg(&library)
                .arg("-o")
                .arg(&exe),
            "bald",
        );
        let status = Command::new(&exe).env("LD_LIBRARY_PATH", t.dir.path()).status().unwrap();
        assert_eq!(status.code(), Some(42), "{pie}");
    }
}
