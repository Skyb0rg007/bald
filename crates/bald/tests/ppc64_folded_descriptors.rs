#![cfg(target_os = "linux")]
use bald_test_support_base::bald_executable;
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
    std::os::unix::fs::symlink(bald_executable(), &lld).unwrap();
    // ELFv1 descriptors are a GNU target; the LLD frontend rejects ABI v1.
    let rejected =
        Command::new(lld).args(["--no-fork", "-shared", "-o"]).arg(t.path("rejected")).args(&objects).output().unwrap();
    assert!(!rejected.status.success(), "LLD accepted ELFv1");
    assert!(
        String::from_utf8_lossy(&rejected.stderr).contains("ELFv1"),
        "{}",
        String::from_utf8_lossy(&rejected.stderr)
    );
    for mode in ["-pie", "-shared"] {
        for icf in ["--icf=all", "--icf=safe"] {
            let image = t.path("out");
            output_ok(
                Command::new(bald_executable())
                    .env("BALD_PERSONALITY", "gnu")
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
