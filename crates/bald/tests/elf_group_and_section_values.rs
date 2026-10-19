#![cfg(target_os = "linux")]
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use bald_test_support_base::elf_tools::{read_at_va, readelf_stdout, sym_addr};
use std::path::Path;
use std::process::Command;

fn link(image: &Path, objects: &[&Path], flags: &[&str]) {
    output_ok(
        Command::new(bald_executable())
            .env("BALD_CACHE", "off")
            .args(["--no-fork", "--threads=1"])
            .args(flags)
            .args(objects)
            .arg("-o")
            .arg(image),
        "link",
    );
}
#[test]
fn non_comdat_groups_survive_partial_links_and_gc_keeps_all_members() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let a = t.compile("a.s", ".section .text.part,\"axG\",@progbits,sig\n.globl _start\n_start: ret\n.section .data.part,\"awG\",@progbits,sig\n.globl kept\nkept: .quad 42\n", &[]);
    let b = t.compile("b.s", ".section .text.part,\"axG\",@progbits,sig\n.local other\nother: ret\n.section .data.part,\"awG\",@progbits,sig\n.quad other\n", &[]);
    let partial = t.path("partial.o");
    link(&partial, &[&a, &b], &["-r"]);
    let groups = readelf_stdout(&["--section-groups"], &partial);
    assert_eq!(groups.matches("group section").count(), 2, "{groups}");
    assert!(!groups.contains("COMDAT"), "{groups}");
    // The second group's relocation section must be in that same group.
    assert!(groups.contains(".rela.data.part"), "{groups}");
    for input in [&a, &partial] {
        let image = t.path("image");
        link(&image, &[input], &["--gc-sections"]);
        assert_eq!(
            read_at_va(&image, sym_addr(&image, "kept"), 8),
            42u64.to_le_bytes()
        );
    }
}

fn nonzero_section_symbol(object: &Path) {
    let mut bytes = std::fs::read(object).unwrap();
    let shoff = u64::from_le_bytes(bytes[40..48].try_into().unwrap()) as usize;
    let count = u16::from_le_bytes(bytes[60..62].try_into().unwrap()) as usize;
    let symtab = (0..count)
        .map(|i| shoff + i * 64)
        .find(|&at| u32::from_le_bytes(bytes[at + 4..at + 8].try_into().unwrap()) == 2)
        .unwrap();
    let start = u64::from_le_bytes(bytes[symtab + 24..symtab + 32].try_into().unwrap()) as usize;
    let size = u64::from_le_bytes(bytes[symtab + 32..symtab + 40].try_into().unwrap()) as usize;
    for offset in (start..start + size).step_by(24) {
        if bytes[offset + 4] & 15 == 3 {
            bytes[offset + 8..offset + 16].copy_from_slice(&4u64.to_le_bytes());
        }
    }
    std::fs::write(object, bytes).unwrap();
}
#[test]
fn section_symbol_values_survive_partial_and_retained_relocations() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let input = t.compile("input.s", ".text\n.globl _start\n_start: ret\n.section .data.foo,\"aw\",@progbits\n.quad 0\n.section .data.ptr,\"aw\",@progbits\n.globl pointer\npointer: .quad .data.foo\n", &[]);
    nonzero_section_symbol(&input);
    let image = t.path("direct");
    link(&image, &[&input], &["--emit-relocs"]);
    let expected = read_at_va(&image, sym_addr(&image, "pointer"), 8);
    let records = readelf_stdout(&["-rW"], &image);
    assert!(records.contains(".data + 4"), "{records}");
    let partial = t.path("partial.o");
    link(&partial, &[&input], &["-r"]);
    let records = readelf_stdout(&["-rW"], &partial);
    assert!(records.contains(".data.foo + 4"), "{records}");
    let via_partial = t.path("via-partial");
    link(&via_partial, &[&partial], &[]);
    assert_eq!(
        read_at_va(&via_partial, sym_addr(&via_partial, "pointer"), 8),
        expected
    );
}

#[test]
fn retained_gc_rechecks_group_membership_when_only_group_words_change() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let input = t.compile("groups.s", ".section .text.start,\"axG\",@progbits,live_group,comdat\n.globl _start\n_start: ret\n.section .data.one,\"awG\",@progbits,live_group,comdat\n.globl one\none: .quad 1\n.section .data.two,\"awG\",@progbits,dead_group,comdat\n.globl two\ntwo: .quad 2\n", &[]);
    let image = t.path("cached");
    let cached = || {
        output_ok(
            Command::new(bald_executable())
                .env_remove("BALD_CACHE")
                .args(["--no-fork", "--threads=1", "--gc-sections"])
                .arg(&input)
                .arg("-o")
                .arg(&image),
            "cached GC link",
        );
    };
    cached();
    assert!(readelf_stdout(&["-sW"], &image).contains(" one"));
    let mut bytes = std::fs::read(&input).unwrap();
    let shoff = u64::from_le_bytes(bytes[40..48].try_into().unwrap()) as usize;
    let count = u16::from_le_bytes(bytes[60..62].try_into().unwrap()) as usize;
    let groups: Vec<_> = (0..count)
        .map(|i| shoff + 64 * i)
        .filter(|&at| u32::from_le_bytes(bytes[at + 4..at + 8].try_into().unwrap()) == 17)
        .map(|at| u64::from_le_bytes(bytes[at + 24..at + 32].try_into().unwrap()) as usize)
        .collect();
    assert_eq!(groups.len(), 2);
    let live_member = groups[0] + 8;
    let dead_member = groups[1] + 4;
    let old_live: [u8; 4] = bytes[live_member..live_member + 4].try_into().unwrap();
    let old_dead: [u8; 4] = bytes[dead_member..dead_member + 4].try_into().unwrap();
    bytes[live_member..live_member + 4].copy_from_slice(&old_dead);
    bytes[dead_member..dead_member + 4].copy_from_slice(&old_live);
    std::fs::write(&input, bytes).unwrap();
    cached();
    let cold = t.path("cold");
    link(&cold, &[&input], &["--gc-sections"]);
    assert_eq!(
        std::fs::read(&image).unwrap(),
        std::fs::read(&cold).unwrap()
    );
    let symbols = readelf_stdout(&["-sW"], &image);
    assert!(
        symbols.contains(" two") && !symbols.contains(" one"),
        "{symbols}"
    );
}
