//! Default-statement placement and logical bounds around empty GNU outputs.
#![cfg(target_os = "linux")]
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok};
use bald_test_support_lld::{Flavor, reference_lld};
use std::collections::BTreeMap;
use std::process::Command;

fn symbols(path: &std::path::Path) -> BTreeMap<String, u64> {
    let output = output_ok(Command::new("nm").arg(path), "nm");
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let value = u64::from_str_radix(fields.next()?, 16).ok()?;
            fields.next()?;
            Some((fields.next()?.to_owned(), value))
        })
        .collect()
}
fn compare(source: &str, flags: &[&str], lld: bool) {
    let t = TestDir::new();
    std::fs::write(t.path("input.s"), source).unwrap();
    output_ok(Command::new("gcc").current_dir(t.dir.path()).args(["-c", "input.s", "-o", "input.o"]), "gcc");
    let mut reference = if lld { reference_lld(Flavor::LdLld) } else { Command::new("ld") };
    output_ok(
        reference.current_dir(t.dir.path()).args(["-Ttext=0x8000000", "input.o", "-o", "ref"]).args(flags),
        "reference",
    );
    let linker = t.path(if lld { "ld.lld" } else { "ld" });
    std::os::unix::fs::symlink(bald_executable(), &linker).unwrap();
    output_ok(
        Command::new(linker)
            .env("BALD_CACHE", "0")
            .current_dir(t.dir.path())
            .args(["-Ttext=0x8000000", "input.o", "-o", "out"])
            .args(flags),
        "bald",
    );
    let reference = symbols(&t.path("ref"));
    let actual = symbols(&t.path("out"));
    for name in ["_start", "buf", "data", "_edata", "__bss_start", "_end"] {
        if let Some(expected) = reference.get(name) {
            assert_eq!(actual.get(name), Some(expected), "lld={lld}, flags={flags:?}, symbol={name}");
        }
    }
}
const TEXT: &str = ".text\n.globl _start\n_start: ret\n";
const BSS: &str = ".bss\n.balign 32\n.globl buf\nbuf: .space 64\n";

#[test]
fn gnu_empty_data_moves_real_bss_but_keeps_logical_bounds() {
    let source = format!("{TEXT}.section .rodata\n.byte 1\n{BSS}");
    for flags in [
        vec!["-Tdata=0x20000000"],
        vec!["-Tdata=0x20000003"],
        vec!["-Tdata=0x10000"],
        vec!["--section-start=.data=0x20000000", "-Tbss=0x30000000"],
    ] {
        compare(&source, &flags, false);
    }
}
#[test]
fn empty_readonly_and_data_descriptions_propagate_in_script_order() {
    let bss = format!("{TEXT}{BSS}");
    for flags in [
        vec!["--section-start=.rodata=0x20000000"],
        vec!["--section-start=.rodata=0x10000000", "-Tdata=0x20000000"],
        vec!["-Tdata=0x20000000", "--section-start=.rodata=0x10000000"],
    ] {
        compare(&bss, &flags, false);
    }
    compare(&format!("{TEXT}.data\n.globl data\ndata: .long 3\n{BSS}"), &["--section-start=.rodata=0x20000000"], false);
    compare(TEXT, &["-Tdata=0x20000000"], false);
}
#[test]
fn empty_readonly_placement_keeps_logical_bounds_when_real_bss_moves() {
    let source = format!("{TEXT}{BSS}");
    for address in ["0x20000000", "0x20000003"] {
        let flag = format!("--section-start=.rodata={address}");
        compare(&source, &[&flag], false);
    }
}
#[test]
fn logical_empty_data_end_precedes_alignment_of_a_real_bss() {
    let source = ".text\n.globl _start\n_start: .fill 17,1,0x90\n.section .rodata\n.balign 8\n.byte 1,2,3\n.bss\n.balign 64\n.globl buf\nbuf: .space 64\n";
    for flags in [
        vec!["-z", "separate-code"],
        vec!["-z", "noseparate-code"],
        vec!["-Trodata-segment=0x20000000", "-z", "separate-code"],
        vec!["-Trodata-segment=0x20000000", "-z", "noseparate-code"],
    ] {
        compare(source, &flags, false);
    }
    compare(&format!("{TEXT}{BSS}"), &["-z", "noseparate-code"], false);
    for address in ["0x200000", "0x20000000", "0x20000003"] {
        let segment = format!("-Trodata-segment={address}");
        for mode in ["separate-code", "noseparate-code"] {
            compare(&format!("{TEXT}{BSS}"), &[&segment, "-z", mode], false);
        }
    }
}
#[test]
fn lld_empty_starts_keep_the_reference_output_only_policy() {
    for source in [format!("{TEXT}{BSS}"), format!("{TEXT}.data\n.globl data\ndata: .long 3\n{BSS}")] {
        compare(&source, &["--section-start=.rodata=0x20000000"], true);
        compare(&source, &["-Tdata=0x20000000"], true);
    }
}
