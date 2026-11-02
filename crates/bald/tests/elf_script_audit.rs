#![cfg(target_os = "linux")]
//! Linker-script layouts where bald produced wrong output without an error.
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use bald_test_support_base::elf_tools::readelf_stdout;
use std::process::Command;

/// GNU ld checks every section's load address against its `AT>` region,
/// including a section whose LMA starts exactly at (or past) the region's end
/// because the region is already full. bald only checked sections whose LMA
/// started inside the region, so a firmware image that does not fit in flash
/// linked silently.
#[test]
fn lma_starting_at_full_region_end_reports_overflow() {
    if !elf_x86_64_host() {
        eprintln!("skipping: no x86-64 ELF host");
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj("full.s", ".text\n.globl _start\n_start: .fill 0x100,1,0x90\n.data\n.fill 0x80,1,1\n", &[]);
    let script = t.path("full.ld");
    std::fs::write(
        &script,
        "MEMORY { FLASH (rx) : ORIGIN = 0x08000000, LENGTH = 0x100\n         RAM (rwx) : ORIGIN = 0x20000000, LENGTH = 0x1000 }\n\
         SECTIONS { .text : { *(.text) } > FLASH\n           .data : { *(.data) } > RAM AT> FLASH }\n",
    )
    .unwrap();
    let output = Command::new(bald_executable())
        .env("BALD_CACHE", "0")
        .arg("-T")
        .arg(&script)
        .arg(&object)
        .arg("-o")
        .arg(t.path("image"))
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "a .data load image placed past the end of FLASH must not link:\n{}",
        readelf_stdout(&["-lW"], &t.path("image"))
    );
    assert!(stderr.contains("FLASH"), "{stderr}");
}

/// An orphan `.init_array` input joins the script's `.init_array` output
/// section, as GNU ld does, even when that section holds only data
/// statements. bald emitted a second `.init_array` section, which
/// `DT_INIT_ARRAYSZ` and `__init_array_end` do not cover, so the orphan's
/// constructors (crtbegin's `frame_dummy` included) never ran.
#[test]
fn orphan_init_array_merges_into_data_only_script_section() {
    if !elf_x86_64_host() {
        eprintln!("skipping: no x86-64 ELF host");
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "ia.s",
        ".text\n.globl _start\n_start: ret\n\
         .section .init_array,\"aw\",@init_array\n.quad 0x1111\n\
         .section .fini_array,\"aw\",@fini_array\n.quad 0x2222\n\
         .data\n.quad 4\n",
        &[],
    );
    let script = t.path("ia.ld");
    std::fs::write(
        &script,
        "SECTIONS { . = 0x1000; .text : { *(.text*) } .data : { *(.data*) }\n\
         .init_array : { QUAD(0x99) } .fini_array : { QUAD(0x98) } .bss : { *(.bss) } }\n",
    )
    .unwrap();
    let image = t.path("image");
    output_ok(
        Command::new(bald_executable())
            .env("BALD_CACHE", "0")
            .arg("-T")
            .arg(&script)
            .arg(&object)
            .arg("-o")
            .arg(&image),
        "link data-only .init_array",
    );
    let sections = readelf_stdout(&["-SW"], &image);
    for (name, size) in [(".init_array", "000010"), (".fini_array", "000010")] {
        let rows: Vec<_> = sections.lines().filter(|line| line.split_whitespace().any(|word| word == name)).collect();
        assert_eq!(rows.len(), 1, "expected one {name} output section:\n{sections}");
        let fields = rows[0].split_once(']').unwrap().1;
        assert_eq!(fields.split_whitespace().nth(4), Some(size), "{name} must hold both entries:\n{sections}");
    }
    let dump = readelf_stdout(&["-x", ".init_array"], &image);
    assert!(dump.contains("99000000 00000000 11110000 00000000"), "{dump}");
}
