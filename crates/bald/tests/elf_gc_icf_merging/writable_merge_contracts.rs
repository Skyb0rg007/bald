#![cfg(target_os = "linux")]
//! Writable `SHF_MERGE` inputs under LLD: a non-empty one links only at
//! `-O0` (never with `-r`), where its strings stay separate writable copies,
//! as they do once `sh_entsize` is 0. bald's ld.lld agrees with LLD.

use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::have;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::PathBuf;

fn setup() -> Option<(AsmLinks, [PathBuf; 2])> {
    if !elf_x86_64_host() || !have(&["clang"]) {
        eprintln!("skipping: needs clang on an x86-64 Linux ELF host");
        return None;
    }
    let t = AsmLinks::new();
    let linkers = [reference_lld_path(Flavor::LdLld), t.bald("ld.lld")];
    Some((t, linkers))
}

#[test]
fn nonempty_writable_merge_sections_link_only_at_o0() {
    let Some((t, linkers)) = setup() else { return };
    for empty in [true, false] {
        let strings = if empty { "" } else { ".asciz \"same\"\n" };
        let obj = t.obj(
            "merge",
            &format!(".section .data.ws,\"awMS\",@progbits,1\n{strings}.text\n.globl _start\n_start: ret\n"),
        );
        for flags in [&[][..], &["-O0"], &["-r"], &["-r", "-O0"]] {
            for linker in &linkers {
                let result = t.link(linker, &[flags, &[obj.as_str()]].concat());
                let what = format!("empty={empty} {flags:?} {}", linker.display());
                let stderr = String::from_utf8_lossy(&result.stderr);
                assert_eq!(result.status.success(), empty || flags == ["-O0"], "{what}: {stderr}");
            }
        }
    }
    let obj = t.obj(
        "order",
        ".section .rodata.s,\"aMS\",@progbits,1\nst: .asciz \"x\"\n.section .meta,\"ao\",@progbits,.rodata.s\n\
         .quad st\n.text\n.globl _start\n_start: ret\n",
    );
    t.link_ok(&linkers[1], &["-O0", &obj]);
}

#[test]
fn unmerged_writable_strings_stay_separate_copies() {
    let Some((t, linkers)) = setup() else { return };
    let obj = t.obj(
        "write",
        ".section .data.ws,\"awMS\",@progbits,1\nw1: .asciz \"same\"\nw2: .asciz \"same\"\n.text\n.globl _start\n\
         _start: lea w1(%rip),%rax; lea w2(%rip),%rcx; movb $88,(%rax); movzbl (%rcx),%edi; mov $60,%eax; syscall\n",
    );
    for linker in &linkers {
        t.link_ok(linker, &["-O0", &obj]);
        assert_eq!(t.exit_code("out"), Some(115), "{}", linker.display());
    }
    let mut data = std::fs::read(t.path(&obj)).unwrap();
    let word = |data: &[u8], at: usize, size: usize| {
        data[at..at + size].iter().rev().fold(0usize, |value, byte| value << 8 | usize::from(*byte))
    };
    let (shoff, count) = (word(&data, 40, 8), word(&data, 60, 2));
    for header in (0..count).map(|index| shoff + index * 64) {
        if word(&data, header + 8, 8) & 0x11 == 0x11 {
            data[header + 56..header + 64].fill(0);
        }
    }
    std::fs::write(t.path(&obj), data).unwrap();
    for linker in &linkers {
        t.link_ok(linker, &[&obj]);
        assert_eq!(t.exit_code("out"), Some(115), "{}", linker.display());
    }
}
