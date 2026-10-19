//! Rebuilt unwind records must preserve relocation operations and input coordinates.
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok, run};
use bald_test_support_base::elf_tools::{available, clang_object, readelf_stdout, sym_addr};
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::{Path, PathBuf};
use std::process::Command;

fn link(linker: &Path, objects: &[PathBuf], image: &Path, threads: &str, relax: bool) {
    let mut command = Command::new(linker);
    command.env("BALD_CACHE", "off");
    if linker == bald_executable() {
        command.args(["--no-fork", threads]);
    }
    command.arg(if relax { "--relax" } else { "--no-relax" });
    output_ok(
        command.args(objects).arg("-o").arg(image),
        "link unwind fixture",
    );
}

#[test]
fn lsda_section_addends_follow_merge_fragments() {
    if !elf_x86_64_host() {
        eprintln!("skipping: x86-64 ELF assembler required");
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "lsda.s",
        r#"
.text
.globl _start
_start:
lea lsda_pointer(%rip),%rax
movslq (%rax),%rcx
add %rcx,%rax
lea lsda_second(%rip),%rdx
cmp %rdx,%rax
setne %dil
movzbl %dil,%edi
mov $60,%eax
syscall
end:
.section .gcc_except_table,"aM",@progbits,8
.byte 0xff,0xff,1,0,0,0,0,0
.globl lsda_second
.hidden lsda_second
lsda_second: .byte 0xff,0xff,1,0,0,0,0,0
.section .eh_frame,"a",@progbits
cie:
.long cie_end-cie-4
.long 0
.byte 1
.asciz "zLR"
.uleb128 1
.sleb128 -8
.byte 16
.uleb128 2
.byte 0x1b,0x1b
.byte 0x0c,7,8
.balign 8
cie_end:
fde:
.long fde_end-fde-4
.long .-cie
.long _start-.
.long end-_start
.uleb128 4
.globl lsda_pointer
.hidden lsda_pointer
lsda_pointer:
.long .gcc_except_table+8-.
.balign 8
fde_end:
.section .note.GNU-stack,"",@progbits
"#,
        &[],
    );
    for linker in [PathBuf::from("ld"), bald_executable()] {
        for threads in ["--threads=1", "--threads=4"] {
            let image = t.path("lsda");
            link(
                &linker,
                std::slice::from_ref(&object),
                &image,
                threads,
                true,
            );
            assert_eq!(run(&image).status.code(), Some(0), "{linker:?}/{threads}");
        }
    }
}

#[test]
fn unwind_section_addends_follow_riscv_instruction_deletions() {
    if !available("clang") {
        eprintln!("skipping: clang required");
        return;
    }
    let t = TestDir::new();
    let object = clang_object(
        &t.path("coordinates.s"),
        r#"
.text
.option rvc
.globl _start,second
_start:
call second
ret
second: ret
.section .eh_frame,"a",@progbits
cie:
.long cie_end-cie-4
.long 0
.byte 1
.asciz "zR"
.uleb128 1
.sleb128 -8
.byte 1
.uleb128 1
.byte 0x1b
.byte 0x0c,2,0
.balign 4
cie_end:
fde1:
.long fde1_end-fde1-4
.long .-cie
.long .text-.
range:
.long 0
.reloc range,R_RISCV_ADD32,.text+10
.reloc range,R_RISCV_SUB32,.text
.uleb128 0
.balign 4
fde1_end:
fde2:
.long fde2_end-fde2-4
.long .-cie
.long .text+10-.
.long 2
.uleb128 0
.balign 4
fde2_end:
"#,
        &["-target", "riscv64-linux-gnu"],
    );
    for linker in [reference_lld_path(Flavor::LdLld), bald_executable()] {
        for relax in [false, true] {
            // LLD also leaves these section-symbol unwind addends stale
            // after relaxation. Its unrelaxed link checks the input fixture;
            // the relaxed oracle is the final emitted function addresses.
            if relax && linker != bald_executable() {
                continue;
            }
            for threads in ["--threads=1", "--threads=4"] {
                let image = t.path("coordinates");
                link(
                    &linker,
                    std::slice::from_ref(&object),
                    &image,
                    threads,
                    relax,
                );
                let start = sym_addr(&image, "_start");
                let second = sym_addr(&image, "second");
                if linker == bald_executable() {
                    assert_eq!(second - start, if relax { 6 } else { 10 });
                }
                let frames = readelf_stdout(&["--debug-dump=frames"], &image);
                for (lo, hi) in [(start, second), (second, second + 2)] {
                    assert!(
                        frames.contains(&format!("pc={lo:016x}..{hi:016x}")),
                        "{linker:?}/{relax}/{threads}: {frames}"
                    );
                }
            }
        }
    }
}

#[test]
fn cie_dedup_keeps_distinct_relocation_operations() {
    if !available("clang") {
        eprintln!("skipping: clang required");
        return;
    }
    let t = TestDir::new();
    let delta = clang_object(
        &t.path("delta.s"),
        ".globl delta\n.hidden delta\n.set delta,8\n",
        &["-target", "riscv64-linux-gnu"],
    );
    let mut objects = Vec::new();
    for (name, operation, expected) in [("_start", "ADD8", 24), ("second", "SUB8", 8)] {
        let object = clang_object(
            &t.path(&format!("{name}.s")),
            &format!(
                r#"
.text
.globl {name}
{name}: ret
.section .eh_frame,"a",@progbits
cie:
.long cie_end-cie-4
.long 0
.byte 1
.asciz "zR"
.uleb128 1
.sleb128 -8
.byte 1
.uleb128 1
.byte 0x1b
.byte 0x0c,2
operand: .byte 16
.reloc operand,R_RISCV_{operation},delta
.balign 4
cie_end:
fde:
.long fde_end-fde-4
.long .-cie
.long {name}-.
.long 2
.uleb128 0
.balign 4
fde_end:
"#
            ),
            &["-target", "riscv64-linux-gnu"],
        );
        // A singleton reference link independently checks each relocated rule.
        // LLD currently folds the two operations together in a combined link.
        let image = t.path("singleton");
        link(
            &reference_lld_path(Flavor::LdLld),
            &[object.clone(), delta.clone()],
            &image,
            "--threads=1",
            true,
        );
        let frames = readelf_stdout(&["--debug-dump=frames"], &image);
        assert!(
            frames.contains(&format!("DW_CFA_def_cfa: r2 (sp) ofs {expected}")),
            "{frames}"
        );
        objects.push(object);
    }
    objects.push(delta);
    for threads in ["--threads=1", "--threads=4"] {
        let image = t.path("combined");
        link(&bald_executable(), &objects, &image, threads, true);
        let frames = readelf_stdout(&["--debug-dump=frames"], &image);
        assert_eq!(frames.matches(" CIE\n").count(), 2, "{frames}");
        for expected in [24, 8] {
            assert!(
                frames.contains(&format!("DW_CFA_def_cfa: r2 (sp) ofs {expected}")),
                "{frames}"
            );
        }
    }
}
