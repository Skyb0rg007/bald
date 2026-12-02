#![cfg(target_os = "linux")]
use bald_test_support_base::bald_bfd_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok};
use bald_test_support_base::elf_tools::{clang_object, read_at_va, readelf_stdout, sym_addr_opt};
use std::process::Command;

#[test]
fn folded_elfv1_descriptor_entry_words_are_relocated_in_pic_images() {
    let t = TestDir::new();
    let objects: Vec<_> = ["first", "second"].iter().map(|name| {
        let source = format!(".abiversion 1\n.section .text.{name},\"ax\"\n.Lcode: li 3,7\nblr\n.section .opd,\"aw\"\n.p2align 3\n.globl {name}\n.type {name},@function\n{name}: .quad .Lcode, .TOC.@tocbase, 0\n.size {name},24\n");
        clang_object(&t.path(&format!("{name}.s")), &source, &["--target=powerpc64-linux-gnu"])
    }).collect();
    let lld = t.path("ld.lld");
    bald_test_support_lld::stage_elf_linker(bald_bfd_executable(), &lld).unwrap();
    for program in [bald_bfd_executable(), lld] {
        for mode in ["-pie", "-shared"] {
            for icf in ["--icf=all", "--icf=safe"] {
                let image = t.path("out");
                if program.file_name().is_some_and(|name| name == "ld.lld") {
                    let rejected = Command::new(&program)
                        .args(["--no-fork", mode, icf, "-e", "first", "-o"])
                        .arg(&image)
                        .args(&objects)
                        .output()
                        .unwrap();
                    assert!(!rejected.status.success());
                    assert!(String::from_utf8_lossy(&rejected.stderr).contains("ELFv1"));
                    continue;
                }
                output_ok(
                    Command::new(&program)
                        .args(["-flavor", "ld.bfd"])
                        .args(["--no-fork", mode, icf, "-e", "first", "-o"])
                        .arg(&image)
                        .args(&objects),
                    "PPC64 link",
                );
                let entries: Vec<_> = ["first", "second"]
                    .iter()
                    .map(|name| {
                        let descriptor = sym_addr_opt(&image, name).unwrap();
                        let entry = u64::from_be_bytes(read_at_va(&image, descriptor, 8).try_into().unwrap());
                        let relocs = readelf_stdout(&["-rW"], &image);
                        assert!(
                            relocs.lines().any(|line| line
                                .split_whitespace()
                                .next()
                                .and_then(|v| u64::from_str_radix(v, 16).ok())
                                == Some(descriptor)
                                && line.contains("R_PPC64_RELATIVE")),
                            "{mode} {icf} {name}: {relocs}"
                        );
                        entry
                    })
                    .collect();
                if icf == "--icf=all" {
                    assert_eq!(entries[0], entries[1]);
                }
            }
        }
    }
}
