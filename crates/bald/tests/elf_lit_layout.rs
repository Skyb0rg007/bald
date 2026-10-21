#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_base::elf_tools::{clang_object, readelf_stdout, sym_addr};
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::Path;
use std::process::{Command, Output};

fn success(output: Output) {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn link(linker: &Path, image: &Path, objects: &[&Path], flags: &[&str]) {
    success(
        Command::new(linker)
            .env("BALD_CACHE", "0")
            .args(flags)
            .args(objects)
            .arg("-o")
            .arg(image)
            .output()
            .unwrap(),
    );
}

#[test]
fn elf32_defsym_wraps_before_symbol_emission_and_relocation() {
    let t = TestDir::new();
    for (target, mask) in [
        ("riscv32-linux-gnu", u32::MAX as u64),
        ("i386-linux-gnu", u32::MAX as u64),
        ("armv7-linux-gnueabi", u32::MAX as u64),
        ("riscv64-linux-gnu", u64::MAX),
    ] {
        let directive = if mask == u64::MAX { ".quad" } else { ".long" };
        let object = clang_object(
            &t.path("start.s"),
            &format!(
                ".text\n.globl _start\n_start: .byte 0\n.data\n.globl pointer\npointer: {directive} bar\n"
            ),
            &[&format!("--target={target}")],
        );
        for linker in [bald_executable(), reference_lld_path(Flavor::LdLld)] {
            let image = t.path("image");
            link(
                &linker,
                &image,
                &[&object],
                &["--defsym=bar=_start+8-0x80000800", "--defsym=alias=bar"],
            );
            let expected = sym_addr(&image, "_start")
                .wrapping_add(8)
                .wrapping_sub(0x80000800)
                & mask;
            assert_eq!(sym_addr(&image, "bar"), expected, "{target} {linker:?}");
            assert_eq!(sym_addr(&image, "alias"), expected, "{target} {linker:?}");
        }
    }
}

#[test]
fn lld_keeps_empty_input_sections_and_their_symbol_identity() {
    let t = TestDir::new();
    let linker = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &linker).unwrap();
    let object = clang_object(
        &t.path("empty.s"),
        ".text\n.globl f\n.type f,@function\nf:\n.section .empty,\"ax\",@progbits\n.globl g\n.type g,@function\ng:\n.data\n.long 1\n",
        &[],
    );
    for mode in ["-shared", "-pie", "-static"] {
        for linker in [&linker, &reference_lld_path(Flavor::LdLld)] {
            let image = t.path("image");
            link(linker, &image, &[&object], &[mode, "-e", "f"]);
            let sections = readelf_stdout(&["-SW"], &image);
            let symbols = readelf_stdout(&["-Ws"], &image);
            for (symbol, section) in [("f", ".text"), ("g", ".empty")] {
                let row = sections
                    .lines()
                    .find(|line| line.split_whitespace().any(|s| s == section))
                    .unwrap();
                let index: u32 = row
                    .trim()
                    .strip_prefix('[')
                    .unwrap()
                    .split(']')
                    .next()
                    .unwrap()
                    .trim()
                    .parse()
                    .unwrap();
                let rows: Vec<_> = symbols
                    .lines()
                    .filter(|line| line.split_whitespace().last() == Some(symbol))
                    .collect();
                assert!(!rows.is_empty(), "{symbols}");
                for row in rows {
                    assert_eq!(
                        row.split_whitespace()
                            .nth(6)
                            .unwrap()
                            .parse::<u32>()
                            .unwrap(),
                        index,
                        "{mode}: {symbols}"
                    );
                }
            }
        }
    }
}

#[test]
fn partial_script_groups_share_their_replayed_output_storage() {
    let t = TestDir::new();
    let object = clang_object(
        &t.path("group.s"),
        ".text\n.long 5\n.section .text.foo,\"axG\",@progbits,foo,comdat\n.globl foo\nfoo: .quad 0x11223344\n.section .text.bar,\"axG\",@progbits,bar,comdat\n.globl bar\nbar: .quad 0x55667788\n",
        &[],
    );
    let script = t.path("combine.lds");
    std::fs::write(&script, "SECTIONS { .text : { *(.text .text.*) } }").unwrap();
    // lld merges the group members into the scripted `.text`; GNU ld (and
    // bald in its default GNU mode) keeps each as its own grouped section.
    let bald_lld = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &bald_lld).unwrap();
    let gnu = t.path("gnu.o");
    link(
        &bald_executable(),
        &gnu,
        &[&object, &object],
        &["-r", "-T", script.to_str().unwrap()],
    );
    let sections = readelf_stdout(&["-SW"], &gnu);
    for name in [".text.foo", ".text.bar"] {
        assert!(
            sections
                .lines()
                .any(|line| line.contains(name) && line.contains("AXG")),
            "{sections}"
        );
    }
    let mut reference = None;
    for linker in [reference_lld_path(Flavor::LdLld), bald_lld] {
        let image = t.path("partial.o");
        link(
            &linker,
            &image,
            &[&object, &object],
            &["-r", "-T", script.to_str().unwrap()],
        );
        let sections = readelf_stdout(&["-SW"], &image);
        let mut text: Vec<_> = sections
            .lines()
            .filter_map(|line| {
                let fields: Vec<_> = line.split_whitespace().collect();
                let i = fields.iter().position(|s| *s == ".text")?;
                Some((fields[i + 4].to_string(), fields[i + 6].to_string()))
            })
            .collect();
        text.sort();
        assert_eq!(text.len(), 1, "{sections}");
        if let Some(reference) = &reference {
            assert_eq!(&text, reference);
        } else {
            reference = Some(text);
        }
        let groups = readelf_stdout(&["-g"], &image);
        assert_eq!(groups.matches("contains 1 sections").count(), 2, "{groups}");
        link(&linker, &t.path("again.o"), &[&image, &object], &["-r"]);
    }
}
