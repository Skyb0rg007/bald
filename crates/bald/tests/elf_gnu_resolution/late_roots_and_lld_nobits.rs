#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use bald_test_support_base::bald_bfd_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use std::process::Command;

#[test]
fn late_gnu_roots_follow_transitive_metadata() {
    if !elf_x86_64_host() {
        return;
    }
    for root in ["symbol", "keep", "export", "marker"] {
        let mut t = TestDir::new();
        t.compile("roots.s", &format!(".text\n.globl _start\n_start: {}\nret\n.section keepme,\"aw\",@progbits\n.globl kk\nkk: .quad mx\n.section .meta,\"\",@progbits\nmx: .quad my\n.section .meta2,\"\",@progbits\nmy: .quad dd\n.section .data.dd,\"aw\",@progbits\ndd: .quad 42\n", if root == "marker" { "lea __start_keepme(%rip),%rax" } else { "nop" }), &[]);
        let script = t.path("roots.ld");
        std::fs::write(
            &script,
            "SECTIONS { . = 0x400000; .text : { *(.text) } keepme : { KEEP(*(keepme)) } .data : { *(.data*) } }",
        )
        .unwrap();
        let mut command = Command::new(bald_bfd_executable());
        command
            .env("BALD_CACHE", "0")
            .args(["--no-fork", "--gc-sections"])
            .args(&t.objects)
            .arg("-o")
            .arg(t.path("out"));
        match root {
            "symbol" => {
                command.args(["-u", "kk"]);
            }
            "keep" => {
                command.arg("-T").arg(&script);
            }
            "export" => {
                command.args(["-shared"]);
            }
            _ => {}
        }
        output_ok(&mut command, root);
    }
}

#[test]
fn lld_nobits_never_evaluates_captured_data() {
    if !elf_x86_64_host() {
        return;
    }
    for noload in ["", "(NOLOAD)"] {
        let mut t = TestDir::new();
        t.compile("data.s", ".text\n.globl _start\n_start: ret\n.section .noinit,\"aw\",@nobits\n.zero 4\n", &[]);
        let script = t.path("data.ld");
        std::fs::write(&script, format!("SECTIONS {{ . = 0x400000; .text : {{ *(.text) }} .noinit {noload} : {{ QUAD(DEFINED(_start) ? missing : .) *(.noinit) }} }}")).unwrap();
        let alias = t.path("ld.lld");
        bald_test_support_lld::stage_elf_linker(bald_bfd_executable(), &alias).unwrap();
        output_ok(
            Command::new(alias)
                .env("BALD_CACHE", "0")
                .arg("-T")
                .arg(script)
                .args(&t.objects)
                .arg("-o")
                .arg(t.path("out")),
            "nobits data",
        );
    }
}
