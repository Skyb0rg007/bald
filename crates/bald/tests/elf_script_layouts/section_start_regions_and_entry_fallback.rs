#![cfg(target_os = "linux")]
//! Script layouts where `--section-start`, `INSERT` or a missing `ENTRY`
//! meet the rest of the script, against GNU ld 2.42 and LLD 23.
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use std::path::Path;
use std::process::Command;

const INPUT: &str = ".globl _start\n.text\n_start: nop; ret\n.section .rodata,\"a\"\n.quad 1\n\
    .section .data,\"aw\"\n.quad 2\n.section .bss,\"aw\",@nobits\n.zero 0x40\n\
    .section .orph1,\"a\"\n.quad 5\n.section .note.GNU-stack,\"\",@progbits\n";

const REGIONS: &str = "MEMORY { ROM (rx) : ORIGIN = 0x1000, LENGTH = 0x1000\n\
    RAM (w!x) : ORIGIN = 0x20000, LENGTH = 0x1000 }\n\
    SECTIONS { .text : { *(.text*) } >ROM .data : { *(.data) } >RAM AT>ROM .bss : { *(.bss) } >RAM }\n";

/// `(name, address, file offset)` of each section, from `readelf -SW`.
fn sections(image: &Path) -> Vec<(String, u64)> {
    let out = output_ok(Command::new("readelf").arg("-SW").arg(image), "readelf");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split(']').nth(1)?.split_whitespace().collect();
            Some((fields.first()?.to_string(), u64::from_str_radix(fields.get(2)?, 16).ok()?))
        })
        .collect()
}

fn address(image: &Path, name: &str) -> u64 {
    sections(image).into_iter().find(|(section, _)| section == name).unwrap_or_else(|| panic!("no {name}")).1
}

fn script(t: &TestDir, text: &str) -> String {
    let path = t.path("link.t");
    std::fs::write(&path, text).unwrap();
    path.to_str().unwrap().to_string()
}

/// GNU ld's `lang_end` falls back on `start` for a replacing script without
/// ENTRY, but only looks it up: unlike an ENTRY or `-e` name it is no
/// undefined root, so it extracts no archive member and is not listed.
#[test]
fn gnu_fallback_start_entry_extracts_nothing() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("b.s", ".text\n.globl foo\nnop\nfoo: ret\n.section .note.GNU-stack,\"\",@progbits\n", &[]);
    let member = t.obj("s.s", ".text\n.globl start\nstart: ret\n.section .note.GNU-stack,\"\",@progbits\n", &[]);
    output_ok(Command::new("ar").arg("rcs").arg(t.path("libs.a")).arg(&member), "ar");
    let path = script(&t, "SECTIONS { . = 0x1000; .text : { *(.text) } }");
    let libs = t.path("libs.a");
    let exe = t.link_ok(&["-flavor", "ld.bfd", "-T", &path, libs.to_str().unwrap()]);
    let symbols = output_ok(Command::new("nm").arg(&exe), "nm");
    let symbols = String::from_utf8_lossy(&symbols.stdout);
    assert!(!symbols.contains("start"), "{symbols}");
    let header = output_ok(Command::new("readelf").arg("-h").arg(&exe), "readelf");
    assert!(String::from_utf8_lossy(&header.stdout).contains("Entry point address:               0x1000"));
}

/// An INSERT-only script augments LLD's built-in order, which under
/// `-z noseparate-code` puts read-only data ahead of code.
#[test]
fn lld_insert_script_keeps_read_only_data_before_code() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("a.s", INPUT, &[]);
    let path = script(&t, "SECTIONS { .myo : { *(.orph1) } } INSERT AFTER .data;");
    let exe = t.link_ok(&["-flavor", "ld.lld", "-z", "noseparate-code", "-T", &path]);
    assert!(address(&exe, ".rodata") < address(&exe, ".text"), "{:?}", sections(&exe));
    // As without the script.
    let plain = t.link_ok(&["-flavor", "ld.lld", "-z", "noseparate-code"]);
    assert!(address(&plain, ".rodata") < address(&plain, ".text"));
}

/// GNU ld gives a section with a `--section-start` address and no AT of its
/// own that address as its LMA too, whatever the previous section loads at.
#[test]
fn gnu_section_start_orphan_loads_at_its_address_under_memory() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("a.s", INPUT, &[]);
    let path = script(&t, REGIONS);
    let exe = t.link_ok(&["-flavor", "ld.bfd", "-T", &path, "--section-start=.orph1=0x30000"]);
    let segments = output_ok(Command::new("readelf").arg("-lW").arg(&exe), "readelf");
    let segments = String::from_utf8_lossy(&segments.stdout);
    assert!(
        segments.lines().any(|line| line.contains("LOAD") && line.contains("0x0000000000030000 0x0000000000030000")),
        "{segments}"
    );
}

/// LLD finds a memory region for a `--section-start` section as for any
/// other (an orphan continues the previous one), and reports overflowing it.
#[test]
fn lld_section_start_outside_its_region_overflows() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("a.s", INPUT, &[]);
    let path = script(&t, REGIONS);
    let (_, output) = t.link(&["-flavor", "ld.lld", "-T", &path, "--section-start=.orph1=0x30000"]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success() && stderr.contains("will not fit in region `RAM'"), "{stderr}");
    assert!(stderr.contains("overflowed by 61448 bytes"), "{stderr}");
    // Inside the region it links.
    t.link_ok(&["-flavor", "ld.lld", "-T", &path, "--section-start=.orph1=0x20800"]);
}
