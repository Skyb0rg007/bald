#![cfg(target_os = "linux")]
//! `--gc-sections` of merge sections a linker script places, in both
//! personalities against GNU ld 2.44 and LLD: unreferenced merge sections are
//! collected unless `KEEP`, and wholly dead ones always.

use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::{gnu_ld, have};
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::PathBuf;

fn setup() -> Option<(AsmLinks, [(PathBuf, PathBuf); 2])> {
    if !elf_x86_64_host() || !have(&["clang"]) || !gnu_ld().is_file() {
        eprintln!("skipping: needs clang and GNU ld 2.44 on an x86-64 Linux ELF host");
        return None;
    }
    let t = AsmLinks::new();
    let pairs = [(gnu_ld(), t.bald("ld.bfd")), (reference_lld_path(Flavor::LdLld), t.bald("ld.lld"))];
    Some((t, pairs))
}

fn contains(data: &[u8], needle: &[u8]) -> bool {
    data.windows(needle.len()).any(|window| window == needle)
}

#[test]
fn unreferenced_script_merge_sections_are_collected_unless_kept() {
    let Some((t, pairs)) = setup() else { return };
    let obj = t.obj(
        "dead",
        ".globl _start\n.text\n_start: ret\n.section .rodata.str1.1,\"aMS\",@progbits,1\n.asciz \"deadstring\"\n\
         .section .rodata.cst8,\"aM\",@progbits,8\n.quad 7\n",
    );
    for (reference, bald) in &pairs {
        for keep in [false, true] {
            let pattern = if keep { "KEEP(*(.rodata*))" } else { "*(.rodata*)" };
            t.write(
                "s.lds",
                &format!("ENTRY(_start) SECTIONS {{ . = 0x10000; .text : {{ *(.text*) }} .rodata : {{ {pattern} }} }}"),
            );
            for linker in [reference, bald] {
                let image = t.link_to_ok(linker, "out", &["--gc-sections", "-T", "s.lds", &obj], false);
                assert_eq!(contains(&image, b"deadstring"), keep, "keep={keep} {}", linker.display());
            }
        }
    }
}

/// Separate RX and R LOADs must not share a page: the later R mapping
/// otherwise removes execute permission from `_start` in both linkers. bald
/// follows GNU's whole-section GC in both personalities; LLD alone collects
/// pieces within a live merge section.
#[test]
fn dead_pieces_of_a_live_merge_section_stay_and_dead_merge_sections_go() {
    let Some((t, pairs)) = setup() else { return };
    let obj = t.obj(
        "pieces",
        ".globl _start\n.text\n_start: lea live(%rip),%rax\nmovzbl (%rax),%edi\nmov $60,%eax\nsyscall\n\
         .section .rodata.str1.1,\"aMS\",@progbits,1\n.asciz \"deadstring\"\nlive: .asciz \"live\"\n\
         .section .rodata.str.dead,\"aMS\",@progbits,1\n.asciz \"WHOLE_DEAD_MERGE_MUST_DIE\"\n",
    );
    t.write(
        "s.lds",
        "ENTRY(_start) SECTIONS { . = 0x10000; .text : { *(.text*) } . = ALIGN(0x1000); .rodata : { *(.rodata*) } }",
    );
    for (index, (reference, bald)) in pairs.iter().enumerate() {
        for linker in [reference, bald] {
            let what = linker.display();
            let image = t.link_to_ok(linker, "out", &["--gc-sections", "-T", "s.lds", &obj], false);
            assert_eq!(contains(&image, b"deadstring"), index == 0 || linker == bald, "{what}");
            assert!(!contains(&image, b"WHOLE_DEAD_MERGE_MUST_DIE"), "{what}");
            assert!(contains(&image, b"live\0"), "{what}");
            assert_eq!(t.exit_code("out"), Some(108), "{what}");
        }
    }
}
