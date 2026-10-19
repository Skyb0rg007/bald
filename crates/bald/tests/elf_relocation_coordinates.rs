//! Dynamic records and in-place addends must follow the final byte locations.
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok, run};
use bald_test_support_base::elf_tools::{
    available, clang_object, read_at_va, readelf_stdout, sym_addr,
};
use bald_test_support_elf::elf_debug::relr_places;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::Path;
use std::process::Command;

fn word(image: &Path, address: u64) -> u64 {
    u64::from_le_bytes(read_at_va(image, address, 8).try_into().unwrap())
}

#[test]
fn relr_follows_reversed_legacy_constructor_and_destructor_slots() {
    for count in [1, 16] {
        check_legacy_slots(count);
    }
}

fn check_legacy_slots(count: u64) {
    if !elf_x86_64_host() {
        eprintln!("skipping: x86-64 ELF assembler required");
        return;
    }
    let mut t = TestDir::new();
    let provider = t.obj(
        "provider.s",
        ".text\n.globl remote_hook\n.type remote_hook,@function\nremote_hook: ret\n\
         .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let versions = t.path("versions.ld");
    std::fs::write(&versions, "GLIBC_ABI_DT_RELR { remote_hook; };\n").unwrap();
    let library = t.path("provider.so");
    output_ok(
        Command::new("ld")
            .args(["-shared", "--version-script"])
            .arg(&versions)
            .arg(&provider)
            .arg("-o")
            .arg(&library),
        "link RELR ABI provider",
    );
    for (legacy, array) in [(".ctors", "init"), (".dtors", "fini")] {
        for local_first in [false, true] {
            let (entries, local_offset, remote_offset) = if local_first {
                ("local_hook,remote_hook", 8, 0)
            } else {
                ("remote_hook,local_hook", 0, 8)
            };
            let object = t.obj(
                "hooks.s",
                &format!(
                    ".text\n.globl _start\n_start:\n\
                     lea __{array}_array_start(%rip),%rdx\n\
                     lea local_hook(%rip),%rax\n cmp %rax,{local_offset}(%rdx)\n jne fail\n\
                     mov remote_hook@GOTPCREL(%rip),%rax\n cmp %rax,{remote_offset}(%rdx)\n jne fail\n\
                     xor %edi,%edi\n jmp done\nfail: mov $1,%edi\ndone: mov $60,%eax\n syscall\n\
                     .hidden local_hook\n.type local_hook,@function\nlocal_hook: ret\n\
                     .section {legacy},\"aw\",@progbits\n.balign 8\n.rept {count}\n.quad {entries}\n.endr\n\
                     .section .note.GNU-stack,\"\",@progbits\n"
                ),
                &[],
            );
            for packed in [false, true] {
                for threads in ["--threads=1", "--threads=4"] {
                    for linker in [Path::new("ld").to_path_buf(), bald_executable()] {
                        let image = t.path("hooks");
                        let mut command = Command::new(&linker);
                        command.env("BALD_CACHE", "off").args([
                            "-pie",
                            "--dynamic-linker",
                            "/lib64/ld-linux-x86-64.so.2",
                        ]);
                        if linker == bald_executable() {
                            command.args(["--no-fork", threads]);
                        }
                        if packed {
                            command.args(["-z", "pack-relative-relocs"]);
                        }
                        output_ok(
                            command.arg(&object).arg(&library).arg("-o").arg(&image),
                            "link legacy pointer list",
                        );
                        assert_eq!(
                            run(&image).status.code(),
                            Some(0),
                            "{legacy}/{local_first}/{packed}/{linker:?}"
                        );
                        if packed {
                            let start = sym_addr(&image, &format!("__{array}_array_start"));
                            let expected: Vec<_> = (0..count)
                                .map(|index| start + index * 16 + local_offset)
                                .collect();
                            assert_eq!(relr_places(&image), expected);
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn subalign_keeps_unaligned_sites_out_of_relr_without_disabling_other_packing() {
    for count in [1, 32] {
        check_subalign(count);
    }
}

fn check_subalign(count: u64) {
    if !elf_x86_64_host() {
        eprintln!("skipping: x86-64 ELF assembler required");
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "pointers.s",
        &format!(
            ".text\n.globl _start\n_start:\n\
         lea target(%rip),%rax\n cmp %rax,pointer(%rip)\n jne fail\n\
         cmp %rax,stable(%rip)\n jne fail\n xor %edi,%edi\n jmp done\n\
         fail: mov $1,%edi\ndone: mov $60,%eax\n syscall\n\
         .section .data.pointers,\"aw\",@progbits\n.balign 8\n\
         .globl pointer\npointer: .rept {count}\n.quad target\n.endr\n\
         .data\n.balign 8\n.globl stable\nstable: .quad target\n\
         .globl target\n.hidden target\ntarget: .quad 42\n\
         .section .note.GNU-stack,\"\",@progbits\n"
        ),
        &[],
    );
    for alignment in [1, 2, 4, 8] {
        let script = t.path("layout.ld");
        std::fs::write(&script, format!(
            "SECTIONS {{ .pointers : SUBALIGN({alignment}) {{ BYTE(0x55); *(.data.pointers) }} }} INSERT AFTER .data;\n"
        )).unwrap();
        for deferred in [false, true] {
            for threads in ["--threads=1", "--threads=4"] {
                let image = t.path("subalign");
                let mut command = Command::new(bald_executable());
                command
                    .env("BALD_CACHE", "off")
                    .args([
                        "--no-fork",
                        threads,
                        "-pie",
                        "--dynamic-linker",
                        "/lib64/ld-linux-x86-64.so.2",
                        "-z",
                        "pack-relative-relocs",
                        "-T",
                    ])
                    .arg(&script);
                if deferred {
                    command.arg("--no-apply-dynamic-relocs");
                }
                output_ok(
                    command.arg(&object).arg("-o").arg(&image),
                    "link SUBALIGN pointers",
                );
                let pointer = sym_addr(&image, "pointer");
                let stable = sym_addr(&image, "stable");
                let target = sym_addr(&image, "target");
                let mut expected = vec![stable];
                if alignment == 8 {
                    expected.extend((0..count).map(|index| pointer + index * 8));
                }
                expected.sort_unstable();
                assert_eq!(relr_places(&image), expected);
                assert_eq!(
                    word(&image, pointer),
                    if deferred && alignment < 8 { 0 } else { target }
                );
                assert_eq!(word(&image, stable), target);
                assert_eq!(
                    run(&image).status.code(),
                    Some(0),
                    "align={alignment}, deferred={deferred}"
                );
            }
        }
    }
}

#[test]
fn deferred_relocations_clear_relaxed_sites_and_preserve_neighbors_and_relr_addends() {
    for count in [1, 32] {
        check_deferred(count);
    }
}

fn check_deferred(count: usize) {
    if !available("clang") {
        eprintln!("skipping: clang RISC-V assembler required");
        return;
    }
    let t = TestDir::new();
    let reference = reference_lld_path(Flavor::LdLld);
    let provider = clang_object(
        &t.path("provider.s"),
        ".data\n.globl imported\n.type imported,@object\n.size imported,8\nimported: .quad 42\n",
        &["--target=riscv64-linux-gnu"],
    );
    let versions = t.path("versions.ld");
    std::fs::write(&versions, "GLIBC_ABI_DT_RELR { imported; };\n").unwrap();
    let library = t.path("provider.so");
    output_ok(
        Command::new(reference)
            .args(["-shared", "--version-script"])
            .arg(&versions)
            .arg(&provider)
            .arg("-o")
            .arg(&library),
        "link RISC-V provider",
    );
    for (calls, padding) in [(1, 0), (2, 0), (1, 4)] {
        for symbolic in [false, true] {
            let object = clang_object(
                &t.path("relaxed.s"),
                &format!(
                    ".option norvc\n.section code,\"awx\",@progbits\n.balign 8\n\
                 .globl _start\n_start:\n{}\n.globl target\ntarget: ret\ncallee: ret\n\
                 .space {padding}\n.globl pointer\npointer: .rept {count}\n.quad {}+7\n.endr\n\
                 .globl neighbor\nneighbor: .quad 0x8877665544332211\n\
                 .data\n.balign 8\n.globl stable\nstable: .quad target\n",
                    "call callee\n".repeat(calls),
                    if symbolic { "imported" } else { "target" }
                ),
                &["--target=riscv64-linux-gnu"],
            );
            for packed in [false, true] {
                for relaxed in [false, true] {
                    for mode in ["-no-pie", "-pie", "-shared"] {
                        if !symbolic && mode == "-no-pie" {
                            continue;
                        }
                        for threads in ["--threads=1", "--threads=4"] {
                            let image = t.path("relaxed");
                            let mut command = Command::new(bald_executable());
                            command.env("BALD_CACHE", "off").args([
                                "--no-fork",
                                threads,
                                mode,
                                "-z",
                                "notext",
                                "-Bsymbolic",
                                "--no-apply-dynamic-relocs",
                            ]);
                            if packed {
                                command.args(["-z", "pack-relative-relocs"]);
                            }
                            if !relaxed {
                                command.arg("--no-relax");
                            }
                            output_ok(
                                command.arg(&object).arg(&library).arg("-o").arg(&image),
                                "link deferred relaxed records",
                            );
                            let pointer = sym_addr(&image, "pointer");
                            let target = sym_addr(&image, "target");
                            let packed_sites = relr_places(&image);
                            assert_eq!(
                                word(&image, pointer),
                                if packed_sites.contains(&pointer) {
                                    target + 7
                                } else {
                                    0
                                },
                                "{calls}/{padding}/{symbolic}/{packed}/{relaxed}/{mode}"
                            );
                            assert_eq!(
                                word(&image, sym_addr(&image, "neighbor")),
                                0x8877665544332211
                            );
                            if mode != "-no-pie" {
                                let stable = sym_addr(&image, "stable");
                                assert_eq!(
                                    word(&image, stable),
                                    if packed_sites.contains(&stable) {
                                        target
                                    } else {
                                        0
                                    }
                                );
                            }
                            let records = readelf_stdout(&["-rW"], &image);
                            assert!(
                                packed_sites.contains(&pointer)
                                    || records.lines().any(|line| line
                                        .split_whitespace()
                                        .next()
                                        .is_some_and(|offset| u64::from_str_radix(offset, 16)
                                            .ok()
                                            == Some(pointer))),
                                "{records}"
                            );
                        }
                    }
                }
            }
        }
    }
}
