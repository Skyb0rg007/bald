#![cfg(target_os = "linux")]
//! GNU ld 2.44 prepends each new file and each new version to
//! `.gnu.version_r` (`_bfd_elf_link_find_version_dependencies`) as it
//! numbers them: each file lists its versions in descending index order,
//! and the files go by their lowest index, descending. (Which symbol GNU
//! numbers first follows its hash table's traversal, which bald does not
//! reproduce.)

use crate::support::Dir;

#[test]
fn gnu_version_needs_list_the_latest_first() {
    let d = Dir::new("bald-verneed-order");
    d.assemble("a", ".globl a1, a2\na1: ret\na2: ret\n");
    d.write("a.map", "VA1 { global: a1; local: *; };\nVA2 { global: a2; } VA1;\n");
    d.assemble("b", ".globl b1\nb1: ret\n");
    d.write("b.map", "VB { global: b1; local: *; };\n");
    d.assemble("m", ".globl _start\n_start: call a1@PLT\ncall b1@PLT\ncall a2@PLT\n");
    d.link("gnu", &["-shared", "a.o", "--version-script=a.map", "-soname=liba.so", "-o", "liba.so"]);
    d.link("gnu", &["-shared", "b.o", "--version-script=b.map", "-soname=libb.so", "-o", "libb.so"]);
    d.link("gnu", &["m.o", "./liba.so", "./libb.so", "-o", "out"]);
    let text = d.readelf(&["-V", "out"]);
    let needs = &text[text.find(".gnu.version_r").expect(&text)..];
    // Each file's indices, in listing order.
    let mut files: Vec<Vec<u32>> = Vec::new();
    for line in needs.lines() {
        if line.contains("File: ") {
            files.push(Vec::new());
        } else if let Some(index) = line.split("Version: ").nth(1).filter(|_| line.contains("Name: ")) {
            files.last_mut().expect(needs).push(index.trim().parse().unwrap());
        }
    }
    assert_eq!(files.len(), 2, "{needs}");
    for indices in &files {
        assert!(indices.windows(2).all(|pair| pair[0] > pair[1]), "{needs}");
    }
    let lowest: Vec<u32> = files.iter().map(|indices| *indices.last().unwrap()).collect();
    assert!(lowest[0] > lowest[1], "{needs}");
}
