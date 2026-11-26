#![cfg(target_os = "linux")]
//! `--orphan-handling` under LLD scripts: the static relocation tables
//! `--emit-relocs` writes are not orphans, while real orphans, PROGBITS
//! sections merely named like relocation tables and allocated dynamic
//! relocations still are. bald's ld.lld agrees with LLD.

use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_host_tools::have;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::PathBuf;

const SCRIPT: &str = "SECTIONS { . = 0x400000; .text : { *(.text) } . = ALIGN(0x1000); .data : { *(.data) } \
     .bss : { *(.bss) } .debug_info 0 : { *(.debug_info) } .ARM.attributes 0 : { *(.ARM.attributes) } \
     .comment 0 : { *(.comment) } .symtab 0 : { *(.symtab) } .strtab 0 : { *(.strtab) } \
     .shstrtab 0 : { *(.shstrtab) } }";

fn setup() -> Option<(AsmLinks, [PathBuf; 2])> {
    if !elf_x86_64_host() || !have(&["clang"]) {
        eprintln!("skipping: needs clang on an x86-64 Linux ELF host");
        return None;
    }
    let t = AsmLinks::new();
    t.write("layout.ld", SCRIPT);
    let linkers = [reference_lld_path(Flavor::LdLld), t.bald("ld.lld")];
    Some((t, linkers))
}

#[test]
fn emitted_rel_and_rela_tables_are_not_orphans() {
    let Some((t, linkers)) = setup() else { return };
    let targets = [
        (
            "x86_64-linux-gnu",
            ".globl _start\n_start:mov value(%rip),%edi;mov $60,%eax;syscall\n.data\nvalue:.long 42\n.quad _start\n",
            ".rela",
        ),
        (
            "i386-linux-gnu",
            ".globl _start\n_start:mov $1,%eax;mov value,%ebx;int $0x80\n.data\nvalue:.long 42\n.long _start\n",
            ".rel",
        ),
        ("aarch64-linux-gnu", ".globl _start\n_start:mov x0,#42;mov x8,#93;svc #0\n.data\n.xword _start\n", ".rela"),
        (
            "armv7a-linux-gnueabihf",
            ".syntax unified\n.arm\n.globl _start\n_start:mov r0,#42;mov r7,#1;svc #0\n.data\n.word _start\n",
            ".rel",
        ),
    ];
    for (target, source, prefix) in targets {
        let source = format!("{source}.section .debug_info,\"\",%progbits\n.long _start\n");
        let obj = t.obj_for("input", target, &[], &source);
        for policy in ["warn", "error"] {
            for linker in &linkers {
                let what = format!("{target} {policy} {}", linker.display());
                let orphan = format!("--orphan-handling={policy}");
                let result = t.link(linker, &["-T", "layout.ld", "--emit-relocs", &orphan, &obj]);
                let stderr = String::from_utf8_lossy(&result.stderr);
                assert!(result.status.success(), "{what}: {stderr}");
                assert!(!stderr.contains("orphan section"), "{what}: {stderr}");
                let image = Image::read(&t.path("out"));
                for applied in [".data", ".debug_info"] {
                    let header = image.expect(&format!("{prefix}{applied}"));
                    assert!([4, 9].contains(&header.kind), "{what} {applied}");
                    assert!(header.size > 0, "{what} {applied}");
                    assert_eq!(image.sections[header.link as usize].name, ".symtab", "{what} {applied}");
                    assert_eq!(image.sections[header.info as usize].name, applied, "{what}");
                }
                if target.starts_with("x86_64") {
                    assert_eq!(t.exit_code("out"), Some(42), "{what}");
                }
            }
        }
    }
}

#[test]
fn real_orphans_and_relocation_named_progbits_still_report() {
    let Some((t, linkers)) = setup() else { return };
    for section in [".real_orphan", ".rela.lookalike"] {
        let source =
            format!(".globl _start\n_start:ret\n.data\n.quad _start\n.section {section},\"a\",@progbits\n.byte 42\n");
        let obj = t.obj("input", &source);
        for linker in &linkers {
            for policy in ["warn", "error"] {
                let what = format!("{section} {policy} {}", linker.display());
                let orphan = format!("--orphan-handling={policy}");
                let result = t.link(linker, &["-T", "layout.ld", "--emit-relocs", &orphan, &obj]);
                let stderr = String::from_utf8_lossy(&result.stderr);
                assert_eq!(result.status.success(), policy == "warn", "{what}: {stderr}");
                assert!(stderr.contains(section), "{what}: {stderr}");
                assert!(!stderr.contains("orphan section `.rela.data"), "{what}: {stderr}");
            }
        }
    }
}

#[test]
fn allocated_dynamic_relocations_still_report() {
    let Some((t, linkers)) = setup() else { return };
    let obj = t.obj("input", ".globl _start\n_start:ret\n.data\n.quad external\n");
    for linker in &linkers {
        let result = t.link(linker, &["-shared", "-T", "layout.ld", "--orphan-handling=warn", &obj]);
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(result.status.success(), "{}: {stderr}", linker.display());
        assert!(stderr.contains(".rela.dyn"), "{}: {stderr}", linker.display());
    }
}
