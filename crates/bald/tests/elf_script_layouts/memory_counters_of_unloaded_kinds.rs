#![cfg(target_os = "linux")]
//! `COPY`, `INFO`, `OVERLAY` and `DSECT` output sections assigned to a
//! `MEMORY` region advance its counter as GNU ld 2.44 does: the next
//! section lands at the same address.

use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_host_tools::{gnu_ld, have};

#[test]
fn unloaded_section_kinds_advance_memory_regions_like_gnu() {
    if !elf_x86_64_host() || !have(&["clang"]) || !gnu_ld().is_file() {
        eprintln!("skipping: needs clang and GNU ld 2.44 on an x86-64 Linux ELF host");
        return;
    }
    let t = AsmLinks::new();
    let linkers = [gnu_ld(), t.bald("ld.bfd")];
    let obj = t.obj("memory", ".globl _start\n.text\n_start: ret\n.section .rodata,\"a\"\n.quad 1,2\n.data\n.quad 3\n");
    for kind in ["COPY", "INFO", "OVERLAY", "DSECT"] {
        for contents in ["*(.rodata)", ". = . + 16;"] {
            t.write(
                "s.lds",
                &format!(
                    "MEMORY {{ FLASH (rx) : ORIGIN = 0x10000, LENGTH = 64K RAM (rwx) : ORIGIN = 0x20000000, LENGTH = 16K }} \
                     SECTIONS {{ .text : {{ *(.text) }} > FLASH .cfg ({kind}) : {{ {contents} }} > RAM \
                     .data : {{ *(.data) }} > RAM AT> FLASH }}"
                ),
            );
            t.agree(&linkers, &["-T", "s.lds", &obj], |t| Image::read(&t.path("out")).expect(".data").addr);
        }
    }
}
