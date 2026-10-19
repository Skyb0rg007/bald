//! Final relocation expressions must agree with symbols after folding and deletion.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok, run};
use bald_test_support_base::elf_tools::{read_at_va, readelf_stdout, sym_addr};
use std::path::Path;
use std::process::Command;

fn symbol_size(image: &Path, name: &str) -> u64 {
    let symbols = readelf_stdout(&["-sW"], image);
    symbols
        .lines()
        .find_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            (fields.last() == Some(&name)).then(|| fields[2].parse().unwrap())
        })
        .unwrap()
}

#[test]
fn size_relocations_follow_deleted_instructions_for_local_and_resolved_definitions() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let functions = t.obj(
        "functions.s",
        r#"
.section .text.f,"ax",@progbits
.globl f
.hidden f
.type f,@function
f: nop
jmp g
.size f,.-f
.local endpoint
.type endpoint,@function
endpoint:
.section .text.g,"ax",@progbits
g: nop
jmp h
.size g,.-g
.section .text.h,"ax",@progbits
h: ret
.data
.globl probes
probes:
.quad 0
.reloc probes,R_X86_64_SIZE64,g+7
.long 0
.reloc probes+8,R_X86_64_SIZE32,g-1
.quad 0
.reloc probes+12,R_X86_64_SIZE64,f+3
.quad 0
.reloc probes+20,R_X86_64_SIZE64,endpoint+13
.section .note.GNU-stack,"",@progbits
"#,
        &[],
    );
    let consumer = t.obj(
        "consumer.s",
        r#"
.text
.globl _start
_start:
mov $f@SIZE+5,%edi
mov $60,%eax
syscall
.section .note.GNU-stack,"",@progbits
"#,
        &[],
    );
    for optimized in [false, true] {
        for threads in ["--threads=1", "--threads=4"] {
            for stripped in [false, true] {
                let image = t.path("sizes");
                let mut command = Command::new(bald_executable());
                command
                    .env("BALD_CACHE", "off")
                    .args(["--no-fork", threads]);
                if optimized {
                    command.arg("--optimize-bb-jumps");
                }
                if stripped {
                    command.arg("--strip-all");
                }
                output_ok(
                    command.arg(&functions).arg(&consumer).arg("-o").arg(&image),
                    "link relaxed sizes",
                );
                let expected = if optimized { 1 } else { 6 };
                assert_eq!(run(&image).status.code(), Some(expected + 5));
                if !stripped {
                    assert_eq!(symbol_size(&image, "f"), expected as u64);
                    assert_eq!(symbol_size(&image, "g"), expected as u64);
                    let bytes = read_at_va(&image, sym_addr(&image, "probes"), 28);
                    let word = |at| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
                    assert_eq!(word(0), expected as u64 + 7);
                    assert_eq!(
                        u32::from_le_bytes(bytes[8..12].try_into().unwrap()),
                        expected as u32 - 1
                    );
                    assert_eq!(word(12), expected as u64 + 3);
                    assert_eq!(word(20), 13);
                }
            }
        }
    }
}

#[test]
fn discarded_local_address_records_keep_relaxed_offsets() {
    check_discarded_local_records(false);
}

#[test]
fn discarded_local_size_records_keep_size_expressions() {
    check_discarded_local_records(true);
}

fn check_discarded_local_records(check_size: bool) {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "retained.s",
        r#"
.section .text.f,"ax",@progbits
.globl _start
.type _start,@function
_start: nop
jmp g
.size _start,.-_start
.local endpoint
.type endpoint,@function
endpoint:
.section .text.g,"ax",@progbits
.type g,@function
g: mov $60,%eax
xor %edi,%edi
syscall
.size g,.-g
.data
.globl pointer, sizeword, gsize
pointer: .quad 0
.reloc pointer,R_X86_64_64,endpoint
sizeword: .quad 0
.reloc sizeword,R_X86_64_SIZE64,endpoint+13
gsize: .quad 0
.reloc gsize,R_X86_64_SIZE64,g+7
.section .note.GNU-stack,"",@progbits
"#,
        &[],
    );
    for optimized in [false, true] {
        for discard in ["--discard-none", "--discard-all"] {
            for threads in ["--threads=1", "--threads=4"] {
                let image = t.path("records");
                let mut command = Command::new(bald_executable());
                command.env("BALD_CACHE", "off").args([
                    "--no-fork",
                    "--emit-relocs",
                    discard,
                    threads,
                ]);
                if optimized {
                    command.arg("--optimize-bb-jumps");
                }
                output_ok(
                    command.args(&t.objects).arg("-o").arg(&image),
                    "link retained expressions",
                );
                assert_eq!(run(&image).status.code(), Some(0));
                let records = readelf_stdout(&["-rW"], &image);
                for name in ["pointer", "sizeword", "gsize"] {
                    if (name != "pointer") != check_size {
                        continue;
                    }
                    let place = sym_addr(&image, name);
                    let record = records
                        .lines()
                        .find(|line| {
                            line.split_whitespace()
                                .next()
                                .and_then(|s| u64::from_str_radix(s, 16).ok())
                                == Some(place)
                        })
                        .unwrap();
                    let fields: Vec<_> = record.split_whitespace().collect();
                    let addend = u64::from_str_radix(fields.last().unwrap(), 16).unwrap();
                    let value = if name == "pointer" {
                        u64::from_str_radix(fields[3], 16).unwrap() + addend
                    } else if discard == "--discard-none" && name == "gsize" {
                        symbol_size(&image, "g") + addend
                    } else {
                        // Section/null symbols have Z=0. The retained
                        // endpoint also has size zero, independently of S.
                        addend
                    };
                    let bytes = read_at_va(&image, place, 8);
                    assert_eq!(
                        u64::from_le_bytes(bytes.try_into().unwrap()),
                        value,
                        "{record}"
                    );
                }
            }
        }
    }
}
