#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_base::elf_tools::{clang_object, readelf_stdout, sym_addr};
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
