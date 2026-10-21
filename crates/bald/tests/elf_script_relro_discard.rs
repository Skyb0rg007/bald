#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};
use bald_test_support_base::elf_tools::readelf_stdout;
use std::path::Path;
use std::process::{Command, Output};

fn link(t: &TestDir, objects: &[&Path], script: &str, flags: &[&str]) -> Output {
    std::fs::write(t.path("script.ld"), script).unwrap();
    Command::new(bald_executable())
        .env("BALD_CACHE", "off")
        .args(["--no-fork", "-T"])
        .arg(t.path("script.ld"))
        .args(flags)
        .args(objects)
        .arg("-o")
        .arg(t.path("image"))
        .output()
        .unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

const FREESTANDING: &str = ".text\n.globl _start\n_start: ret\n.data\n.byte 1\n";

#[test]
fn script_relro_region_without_contents_reserves_no_program_header() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj("start.s", FREESTANDING, &[]);
    // GNU ld's default script shape, with nothing to protect between
    // DATA_SEGMENT_ALIGN and DATA_SEGMENT_RELRO_END.
    let script = "SECTIONS { . = 0x400000 + SIZEOF_HEADERS; .text : { *(.text) } \
        . = DATA_SEGMENT_ALIGN(0x1000, 0x1000); .data.rel.ro : { *(.data.rel.ro) } \
        .got : { *(.got) } . = DATA_SEGMENT_RELRO_END(0, .); .data : { *(.data) } \
        . = DATA_SEGMENT_END(.); }";
    let result = link(&t, &[&object], script, &[]);
    assert!(result.status.success(), "{}", stderr(&result));
    let headers = readelf_stdout(&["-lW"], &t.path("image"));
    assert!(!headers.contains("GNU_RELRO"), "{headers}");
    assert!(!headers.contains("NULL"), "{headers}");
}

#[test]
fn script_relro_end_before_data_segment_align_is_rejected() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "pic.s",
        ".text\n.globl f\nf: mov g@GOTPCREL(%rip), %rax\n ret\n.data\n.globl g\ng: .quad 1\n",
        &[],
    );
    for (script, flags) in [
        (
            "SECTIONS { .text : { *(.text) } . = DATA_SEGMENT_RELRO_END(0, .); \
             . = DATA_SEGMENT_ALIGN(0x1000, 0x1000); .got : { *(.got) } }",
            &["-shared"][..],
        ),
        (
            "SECTIONS { .text : { *(.text) } . = DATA_SEGMENT_RELRO_END(0, .); }",
            &[][..],
        ),
    ] {
        let result = link(&t, &[&object], script, flags);
        assert!(!result.status.success(), "{script}");
        let message = stderr(&result);
        assert!(
            message.contains("invalid assignment to location counter")
                && !message.contains("panic"),
            "{message}"
        );
    }
}

#[test]
fn script_relro_region_holding_only_got_plt_head_emits_no_relro_segment() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj("start.s", FREESTANDING, &[]);
    let script = "SECTIONS { . = 0x400000 + SIZEOF_HEADERS; .text : { *(.text) } \
        . = DATA_SEGMENT_ALIGN(0x1000, 0x1000); \
        . = DATA_SEGMENT_RELRO_END(SIZEOF (.got.plt) >= 24 ? 24 : 0, .); }";
    let result = link(&t, &[&object], script, &[]);
    assert!(result.status.success(), "{}", stderr(&result));
    let headers = readelf_stdout(&["-lW"], &t.path("image"));
    assert!(!headers.contains("GNU_RELRO"), "{headers}");
}

#[test]
fn script_discarding_linker_made_plt_is_an_error() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj("call.s", ".text\n.globl f\nf: call ext@PLT\n ret\n", &[]);
    let kept = "SECTIONS { .plt : { *(.plt) } .text : { *(.text) } }";
    let result = link(&t, &[&object], kept, &["-shared"]);
    assert!(result.status.success(), "{}", stderr(&result));
    let discarded = "SECTIONS { /DISCARD/ : { *(.plt) } .plt : { *(.plt) } .text : { *(.text) } }";
    let result = link(&t, &[&object], discarded, &["-shared"]);
    assert!(!result.status.success());
    assert!(
        stderr(&result).contains("discarded output section: `.plt'"),
        "{}",
        stderr(&result)
    );
}

#[test]
fn start_stop_reference_to_section_merged_by_script_is_undefined() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let body = "_start: lea __start_mysec(%rip), %rax\n ret\n.section mysec,\"aw\"\n.quad 1\n";
    let strong = t.obj("strong.s", &format!(".text\n.globl _start\n{body}"), &[]);
    let weak = t.obj(
        "weak.s",
        &format!(".text\n.globl _start\n.weak __start_mysec\n{body}"),
        &[],
    );
    let script = "SECTIONS { .text 0x400000 : { *(.text) } .data : { *(.data) *(mysec) } }";
    let result = link(&t, &[&strong], script, &[]);
    assert!(!result.status.success());
    assert!(
        stderr(&result).contains("undefined symbol: __start_mysec"),
        "{}",
        stderr(&result)
    );
    // A weak reference still resolves to 0, and a section the script keeps
    // under its own name still bounds the marker.
    let result = link(&t, &[&weak], script, &[]);
    assert!(result.status.success(), "{}", stderr(&result));
    let own = "SECTIONS { .text 0x400000 : { *(.text) } mysec : { *(mysec) } }";
    let result = link(&t, &[&strong], own, &[]);
    assert!(result.status.success(), "{}", stderr(&result));
}
