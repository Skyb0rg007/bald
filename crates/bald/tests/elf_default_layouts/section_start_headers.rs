#![cfg(target_os = "linux")]
//! GNU ld maps the ELF headers on the page below the image's lowest
//! section. With `.text` placed by `-Ttext`, that can be a `--section-start`
//! section above the image base, and nothing may then take the headers up
//! with the sections after `.text`.
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use bald_test_support_base::elf_tools::readelf_stdout;
use std::process::Command;

/// (address, flags) of each LOAD.
fn loads(image: &std::path::Path) -> Vec<(u64, String)> {
    readelf_stdout(&["-lW"], image)
        .lines()
        .filter(|line| line.trim_start().starts_with("LOAD"))
        .map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            let hex = |field: &str| u64::from_str_radix(field.trim_start_matches("0x"), 16).unwrap();
            (hex(fields[2]), fields[6..fields.len() - 1].join(" "))
        })
        .collect()
}

#[test]
fn gnu_headers_go_below_a_section_start_under_a_placed_text() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    // The assembler's empty `.data` and `.bss` follow `.text`: their
    // segment used to take the headers and run from the image base over
    // `.far` ("share a page, which one would map over the other").
    let object = t.obj(
        "far.s",
        ".text\n.globl _start\n_start: call farfn\nret\n\
         .section .far,\"ax\",@progbits\n.globl farfn\nfarfn: ret\n",
        &[],
    );
    for (far, headers) in [(0x50_0000u64, 0x4f_f000u64), (0x804_9000, 0x804_8000)] {
        let image = t.path("image");
        output_ok(
            Command::new(bald_executable())
                .env("BALD_CACHE", "0")
                .args(["--personality=gnu", "--no-fork", "-Ttext=0x10000000"])
                .arg(format!("--section-start=.far={far:#x}"))
                .arg(&object)
                .arg("-o")
                .arg(&image),
            "bald",
        );
        assert_eq!(
            loads(&image),
            [(headers, "R".to_owned()), (far, "R E".to_owned()), (0x1000_0000, "R E".to_owned())],
            "--section-start=.far={far:#x}"
        );
    }
}
