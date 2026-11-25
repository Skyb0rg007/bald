#![cfg(target_os = "linux")]
use std::process::Command;

use crate::support::Case;

/// LLD 23.1.1 `-r` keeps every input section name as its own
/// output section (`.rodata.f0.str1.1`, `.rodata.f1.str1.1`, ...), as
/// GNU ld 2.44 does; both link these objects, and so does bald's GNU mode.
/// GCC's `-fdata-sections` puts each function's string literals in such a
/// per-function `SHF_MERGE|SHF_STRINGS` section, so a `-r` (partial) link
/// of any `-fdata-sections` code base with 256 or more of them and two
/// identical ones (here a 12,000-function ppc64 program, then x86-64)
/// reaches this.
#[test]
fn a34_berun_01_lld_relocatable_identical_merge_strings_in_distinct_sections() {
    let case = Case::new();
    let mut src = String::from(".text\n.globl _start\n_start:\n");
    for i in 0..300 {
        // write(1, sN, 5) for every string
        src.push_str(&format!("mov $1,%eax\nmov $1,%edi\nlea s{i}(%rip),%rsi\nmov $5,%edx\nsyscall\n"));
    }
    src.push_str("mov $60,%eax\nxor %edi,%edi\nsyscall\n");
    for i in 0..300 {
        src.push_str(&format!(".section .rodata.f{i}.str1.1,\"aMS\",@progbits,1\ns{i}: .asciz \"same\\n\"\n"));
    }
    let obj = case.asm("x86_64-linux-gnu", "strings", &src);
    case.link("ld.lld", &["-r", "-o", "partial.o", &obj]);
    // Equal bytes in different output sections are not aliases. A release
    // build used to leave all but the first section empty; a later link of
    // identical strings can conceal that corruption.
    let partial = std::fs::read(case.path("partial.o")).unwrap();
    let view = bald_elf64_view::Elf64View::parse(&partial).unwrap();
    for i in 0..300 {
        let name = format!(".rodata.f{i}.str1.1");
        let section = view.sections().find(|section| view.section_name_eq(*section, name.as_bytes())).unwrap();
        assert_eq!(&partial[section.file_range(partial.len()).unwrap()], b"same\n\0", "{name}");
    }
    case.link("ld.lld", &["-o", "prog", "partial.o"]);
    let out = Command::new(case.path("prog")).output().unwrap();
    assert!(out.status.success(), "{out:?}");
    assert_eq!(String::from_utf8_lossy(&out.stdout), "same\n".repeat(300));
}
