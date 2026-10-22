#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_base::elf_tools::{clang_object, read_at_va, readelf_stdout, sym_addr};
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::process::Command;

#[test]
fn empty_code_unwind_entries_never_shadow_live_arm_functions() {
    let t = TestDir::new();
    for (target, big) in [
        ("armv7-linux-gnueabi", false),
        ("armebv7-linux-gnueabi", true),
    ] {
        for large in [false, true] {
            let mut source = String::from(
                ".syntax unified\n.section .text.empty,\"ax\",%progbits\n.globl empty\nempty:\n.fnstart\n.cantunwind\n.fnend\n",
            );
            for i in 0..4 {
                source.push_str(&format!(
                    ".section .text.f{i},\"ax\",%progbits\n.globl f{i}\n.type f{i},%function\nf{i}:\n.fnstart\n.save {{r4,lr}}\nbx lr\n.fnend\n",
                ));
            }
            source.push_str(
                ".text\n.globl __aeabi_unwind_cpp_pr0\n.hidden __aeabi_unwind_cpp_pr0\n__aeabi_unwind_cpp_pr0: bx lr\n",
            );
            if large {
                for i in 0..8200 {
                    source.push_str(&format!(".section .scratch{i},\"\",%progbits\n.byte 0\n"));
                }
            }
            let object = clang_object(
                &t.path("unwind.s"),
                &source,
                &[&format!("--target={target}")],
            );
            for merge in ["--merge-exidx-entries", "--no-merge-exidx-entries"] {
                for mode in ["-shared", "-pie", "-static"] {
                    for linker in [bald_executable(), reference_lld_path(Flavor::LdLld)] {
                        let image = t.path("image");
                        let mut command = Command::new(&linker);
                        command.env("BALD_CACHE", "0").args([
                            mode,
                            merge,
                            "--threads=4",
                            "-e",
                            "f0",
                        ]);
                        if big {
                            command.arg("--be8");
                        }
                        let out = command.arg(&object).arg("-o").arg(&image).output().unwrap();
                        assert!(
                            out.status.success(),
                            "{target} {mode} {merge} {linker:?}: {}",
                            String::from_utf8_lossy(&out.stderr)
                        );
                        let sections = readelf_stdout(&["-SW"], &image);
                        let fields: Vec<_> = sections
                            .lines()
                            .find(|line| line.contains(".ARM.exidx "))
                            .unwrap()
                            .split_whitespace()
                            .collect();
                        let at = fields
                            .iter()
                            .position(|field| *field == ".ARM.exidx")
                            .unwrap();
                        let address = u64::from_str_radix(fields[at + 2], 16).unwrap();
                        let offset = usize::from_str_radix(fields[at + 3], 16).unwrap();
                        let size = usize::from_str_radix(fields[at + 4], 16).unwrap();
                        let bytes = std::fs::read(&image).unwrap();
                        let word = |data: &[u8]| {
                            let data = data.try_into().unwrap();
                            if big {
                                u32::from_be_bytes(data)
                            } else {
                                u32::from_le_bytes(data)
                            }
                        };
                        let entries: Vec<_> = bytes[offset..offset + size]
                            .as_chunks::<8>()
                            .0
                            .iter()
                            .enumerate()
                            .map(|(i, entry)| {
                                let delta = ((word(&entry[..4]) << 1) as i32) >> 1;
                                let function = (address + i as u64 * 8)
                                    .wrapping_add_signed(delta as i64)
                                    as u32 as u64;
                                (function, word(&entry[4..]))
                            })
                            .collect();
                        assert!(
                            entries.windows(2).all(|pair| pair[0].0 < pair[1].0),
                            "{target} {mode} {merge} {large} {linker:?}: {entries:?}"
                        );
                        for i in 0..4 {
                            let function = sym_addr(&image, &format!("f{i}")) & !1;
                            let index = entries.partition_point(|entry| entry.0 <= function);
                            assert!(index > 0);
                            assert_ne!(
                                entries[index - 1].1,
                                1,
                                "f{i} {target} {mode} {merge} {large} {linker:?}: {entries:?}"
                            );
                        }
                    }
                }
            }
        }
    }
}

/// ADR, LDR and LDRD of a PC-relative address — the ARM group relocations
/// `R_ARM_ALU_PC_G*`, `R_ARM_LDR_PC_G*` and `R_ARM_LDRS_PC_G*`, Thumb's
/// `R_ARM_THM_PC8`, `R_ARM_THM_PC12` and `R_ARM_THM_ALU_PREL_11_0` — and
/// the old-style `R_ARM_PC24` branch resolve to ld.lld's bytes, little- and
/// big-endian (BE8), directly and through `-r`.
#[test]
fn pc_relative_address_and_literal_relocations_match_lld() {
    let t = TestDir::new();
    let source = "\
.syntax unified
.arm
.section .text.a,\"ax\",%progbits
.globl _start
.type _start,%function
_start:
  adr r0, near
  adr r0, back
  ldr r1, near
  ldr r1, back
  ldr r1, tfunc
  adr r1, tfunc
  ldrd r2, r3, near
  ldrh r4, back
  .reloc ., R_ARM_ALU_PC_G0_NC, far
  sub r0, pc, #8
  .reloc ., R_ARM_ALU_PC_G1_NC, far
  sub r0, r0, #4
  .reloc ., R_ARM_ALU_PC_G0_NC, far
  sub r0, pc, #8
  .reloc ., R_ARM_ALU_PC_G1, far
  sub r0, r0, #4
  .reloc ., R_ARM_ALU_PC_G2, far
  sub r0, r0, #0
  .reloc ., R_ARM_LDR_PC_G1, far
  ldr r1, [r0, #-8]
  .reloc ., R_ARM_LDR_PC_G2, far
  ldr r1, [r0]
  .reloc ., R_ARM_LDRS_PC_G1, back
  ldrd r2, r3, [r0, #-8]
  .reloc ., R_ARM_LDRS_PC_G2, far
  ldrd r2, r3, [r0]
  .reloc ., R_ARM_PC24, near
  .long 0xebfffffe
  .reloc ., R_ARM_PC24, back
  .long 0x0afffffe
  .reloc ., R_ARM_PC24, far
  .long 0xeafffffe
  bx lr
.globl back
back: .word 7
.section .text.t,\"ax\",%progbits
.thumb
.globl tstart
.type tstart,%function
.thumb_func
tstart:
  adr.w r0, near
  adr.w r0, back
  adr.w r0, tfunc
  ldr.w r1, near
  ldr.w r1, back
  ldr.w r1, tfunc
  .reloc ., R_ARM_THM_PC8, near
  .short 0x4aff
  .reloc ., R_ARM_THM_PC8, near
  .short 0xa0ff
  bx lr
.globl tfunc
.type tfunc,%function
.thumb_func
tfunc: bx lr
.section .text.n,\"ax\",%progbits
.p2align 3
.globl near
near: .word 1, 2
.space 0x12344
.globl far
far: .word 3
";
    for (target, big) in [
        ("armv7-linux-gnueabi", false),
        ("armebv7-linux-gnueabi", true),
    ] {
        let object = clang_object(&t.path("pcrel.s"), source, &[&format!("--target={target}")]);
        let relocatable = t.path("pcrel.r.o");
        let mut outputs = Vec::new();
        for (name, linker, input) in [
            ("lld", reference_lld_path(Flavor::LdLld), &object),
            ("bald", bald_executable(), &object),
            ("bald -r", bald_executable(), &relocatable),
        ] {
            if input == &relocatable {
                let out = Command::new(bald_executable())
                    .env("BALD_CACHE", "0")
                    .args(["-r", "-o"])
                    .arg(&relocatable)
                    .arg(&object)
                    .output()
                    .unwrap();
                assert!(
                    out.status.success(),
                    "{}",
                    String::from_utf8_lossy(&out.stderr)
                );
            }
            let image = t.path("pcrel");
            let mut command = Command::new(&linker);
            command.env("BALD_CACHE", "0").args(["-e", "_start"]);
            if big {
                command.arg("--be8");
            }
            let out = command.arg(input).arg("-o").arg(&image).output().unwrap();
            assert!(
                out.status.success(),
                "{target} {name}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let arm = read_at_va(&image, sym_addr(&image, "_start"), 0x58);
            let thumb = read_at_va(&image, sym_addr(&image, "tstart") & !1, 0x20);
            outputs.push((name, arm, thumb));
        }
        for (name, arm, thumb) in &outputs[1..] {
            assert_eq!(arm, &outputs[0].1, "{target} {name}: ARM");
            assert_eq!(thumb, &outputs[0].2, "{target} {name}: Thumb");
        }
    }
}
