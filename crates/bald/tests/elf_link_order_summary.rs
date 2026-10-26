//! A parsed link-order summary must cover both allocated and debug metadata.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use bald_test_support_base::elf_tools::readelf_stdout;
use bald_test_support_base::fs::make_file_link;
use std::process::Command;

#[test]
fn metadata_outside_a_comdat_follows_its_winning_section() {
    if !elf_x86_64_host() {
        return;
    }
    for flags in ["o", "ao"] {
        let mut t = TestDir::new();
        t.compile(
            "start.s",
            ".text\n.globl _start\n_start: call item\n ret\n",
            &[],
        );
        for name in ["a.s", "b.s"] {
            t.compile(
                name,
                &format!(
                    ".section .text.item,\"axG\",@progbits,item,comdat\n\
                 .weak item\nitem: ret\n\
                 .section meta,\"{flags}\",@progbits,.text.item\n.byte 17\n\
                 .section .note.GNU-stack,\"\",@progbits\n"
                ),
                &[],
            );
        }
        let lld = t.path("ld.lld");
        make_file_link(bald_executable(), &lld).unwrap();
        for gc in [false, true] {
            for linker in [bald_executable(), lld.clone(), "ld".into()] {
                let image = t.path("image");
                let mut command = Command::new(&linker);
                command
                    .env("BALD_CACHE", "off")
                    .args(&t.objects)
                    .arg("-o")
                    .arg(&image);
                if gc {
                    command.arg("--gc-sections");
                }
                output_ok(&mut command, "link duplicate COMDAT with external metadata");
                let headers = readelf_stdout(&["-SW"], &image);
                let size = headers.lines().find_map(|line| {
                    let mut fields = line.split_once(']')?.1.split_whitespace();
                    (fields.next()? == "meta").then_some(())?;
                    u64::from_str_radix(fields.nth(3)?, 16).ok()
                });
                assert_eq!(
                    size,
                    Some(1),
                    "{linker:?}, flags={flags}, gc={gc}: {headers}"
                );
            }
        }
    }
}
