#![cfg(target_os = "linux")]
//! GNU ld places an orphan `.bss` after the last output whose ELF type
//! matches (`_bfd_elf_match_sections_by_type`), as it does for every other
//! orphan class, and only falls back to the last allocated output when no
//! statement has a matching type.
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use bald_test_support_base::elf_tools::readelf_stdout;
use std::path::{Path, PathBuf};
use std::process::Command;

fn link(t: &TestDir, script: &str, object: &Path) -> PathBuf {
    let driver = t.path("ld");
    if !driver.exists() {
        std::os::unix::fs::symlink(bald_executable(), &driver).unwrap();
    }
    let script_path = t.path("layout.ld");
    std::fs::write(&script_path, script).unwrap();
    let image = t.path("image");
    output_ok(
        Command::new(driver).env("BALD_CACHE", "0").arg("-T").arg(script_path).arg(object).arg("-o").arg(&image),
        "ld",
    );
    image
}

/// The allocated sections in section-header order.
fn order(image: &Path) -> Vec<String> {
    let table = readelf_stdout(&["-SW"], image);
    table
        .lines()
        .filter_map(|line| line.split_once(']').map(|(_, rest)| rest.split_whitespace().collect::<Vec<_>>()))
        .filter(|fields| fields.len() > 6 && fields[0].starts_with('.') && fields[6].contains('A'))
        .map(|fields| fields[0].to_owned())
        .collect()
}

#[test]
fn gnu_orphan_bss_follows_the_scripts_last_nobits_output() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "nobits.s",
        ".text\n.globl _start\n_start: ret\n.section .rodata,\"a\"\n.quad 1\n.data\n.long 1\n\
         .section .foo,\"aw\"\n.long 2\n.bss\n.zero 64\n.section .tdata,\"awT\"\n.long 3\n\
         .section .tbss,\"awT\",@nobits\n.zero 16\n.section .nb2,\"aw\",@nobits\n.zero 8\n",
        &[],
    );
    for (script, expected) in [
        // `.tbss` is the only NOBITS output when `.bss` is placed.
        (
            "SECTIONS { .text : { *(.text) } .tdata : { *(.tdata) } .tbss : { *(.tbss) } \
             .data : { *(.data) } .rodata : { *(.rodata) } }",
            &[".text", ".tdata", ".tbss", ".bss", ".nb2", ".data", ".foo", ".rodata"][..],
        ),
        (
            "SECTIONS { .text : { *(.text) } .data : { *(.data) } .tdata : { *(.tdata) } \
             .tbss : { *(.tbss) } .rodata : { *(.rodata) } .foo : { *(.foo) } }",
            &[".text", ".data", ".tdata", ".tbss", ".bss", ".nb2", ".rodata", ".foo"],
        ),
        // No NOBITS statement yet (`.tbss` is a later orphan): the last
        // allocated output, whatever its type.
        (
            "SECTIONS { .text : { *(.text) } .data : { *(.data) } .rodata : { *(.rodata) } \
             .tdata : { *(.tdata) } .foo : { *(.foo) } }",
            &[".text", ".data", ".rodata", ".tdata", ".tbss", ".foo", ".bss", ".nb2"],
        ),
        (
            "SECTIONS { .text : { *(.text) } .nb2 : { *(.nb2) } .data : { *(.data) } .rodata : { *(.rodata) } }",
            &[".text", ".nb2", ".bss", ".data", ".foo", ".rodata", ".tdata", ".tbss"],
        ),
    ] {
        assert_eq!(order(&link(&t, script, &object)), expected, "{script}");
    }
}

/// BFD copies an input's ELF type to its output only where their flags
/// agree, so a `(NOLOAD)` output has none while orphans are placed: an
/// orphan `.bss` passes it by for the NOBITS output before it.
#[test]
fn gnu_orphan_bss_does_not_follow_a_noload_output() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "noload.s",
        ".text\n.globl _start\n_start: ret\n.section .rodata,\"a\"\n.quad 1\n.data\n.quad 5\n\
         .section .rw2,\"aw\"\n.long 6\n.section .nb1,\"aw\",@nobits\n.zero 40\n.bss\n.zero 100\n",
        &[],
    );
    for (script, expected) in [
        (
            "SECTIONS { . = 0x10000; .text : { *(.text*) } .nb1 : { *(.nb1) } .data (NOLOAD) : { *(.data) } \
             .rodata : { *(.rodata) } }",
            &[".text", ".nb1", ".bss", ".data", ".rw2", ".rodata"][..],
        ),
        (
            "SECTIONS { . = 0x10000; .text : { *(.text*) } .nb1 : { *(.nb1) } .rw2 : { *(.rw2) } \
             .data (NOLOAD) : { *(.data) } .rodata : { *(.rodata) } }",
            &[".text", ".nb1", ".bss", ".rw2", ".data", ".rodata"],
        ),
    ] {
        assert_eq!(order(&link(&t, script, &object)), expected, "{script}");
    }
}
