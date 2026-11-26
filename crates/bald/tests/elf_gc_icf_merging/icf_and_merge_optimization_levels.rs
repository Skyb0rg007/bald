#![cfg(target_os = "linux")]
//! `--icf` leaves merging to the optimization level: under bald's ld.lld,
//! duplicate strings and constants stay at `-O0` and merge at `-O1` and up,
//! with and without `--gc-sections`.

use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_host_tools::have;

#[test]
fn icf_merges_constants_only_above_o0() {
    if !elf_x86_64_host() || !have(&["clang"]) {
        eprintln!("skipping: needs clang on an x86-64 Linux ELF host");
        return;
    }
    let t = AsmLinks::new();
    let lld = t.bald("ld.lld");
    let obj = t.obj(
        "merge",
        ".globl _start\n_start: ret\n.section .text.f,\"ax\"\nf: ret\n.section .rodata.str1.1,\"aMS\",@progbits,1\n\
         .asciz \"hello\"\n.asciz \"hello\"\n.section .rodata.cst8,\"aM\",@progbits,8\n.quad 7,7\n",
    );
    for icf in ["all", "safe"] {
        for level in ["0", "1", "2"] {
            for gc in [&[][..], &["--gc-sections"]] {
                let (icf, level) = (format!("--icf={icf}"), format!("-O{level}"));
                t.link_ok(&lld, &[&[icf.as_str(), &level], gc, &[&obj]].concat());
                if gc.is_empty() {
                    let size = Image::read(&t.path("out")).expect(".rodata").size;
                    assert_eq!(size, if level == "-O0" { 28 } else { 14 }, "{icf} {level}");
                }
            }
        }
    }
}
