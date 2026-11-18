#![cfg(target_os = "linux")]
//! GNU ld 2.44 prepends each new file and each new version to
//! `.gnu.version_r` (`_bfd_elf_link_find_version_dependencies`) as it
//! numbers them: each file lists its versions in descending index order,
//! and the files go by their lowest index, descending. (Which symbol GNU
//! numbers first follows its hash table's traversal, which bald does not
//! reproduce.)

use bald_test_support_base::bald_executable;
use std::process::Command;

#[test]
fn gnu_version_needs_list_the_latest_first() {
    let dir = std::env::temp_dir().join(format!("bald-verneed-order-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let write = |name: &str, text: &str| std::fs::write(dir.join(name), text).unwrap();
    let run = |program: &str, args: &[&str]| {
        let out = Command::new(program).current_dir(&dir).env("BALD_CACHE", "0").args(args).output().unwrap();
        assert!(out.status.success(), "{program} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    };
    write("a.s", ".globl a1, a2\na1: ret\na2: ret\n");
    write("a.map", "VA1 { global: a1; local: *; };\nVA2 { global: a2; } VA1;\n");
    write("b.s", ".globl b1\nb1: ret\n");
    write("b.map", "VB { global: b1; local: *; };\n");
    write("m.s", ".globl _start\n_start: call a1@PLT\ncall b1@PLT\ncall a2@PLT\n");
    for name in ["a", "b", "m"] {
        run("as", &[&format!("{name}.s"), "-o", &format!("{name}.o")]);
    }
    let bald = bald_executable();
    let bald = bald.to_str().unwrap();
    run(bald, &["--personality=gnu", "-shared", "a.o", "--version-script=a.map", "-soname=liba.so", "-o", "liba.so"]);
    run(bald, &["--personality=gnu", "-shared", "b.o", "--version-script=b.map", "-soname=libb.so", "-o", "libb.so"]);
    run(bald, &["--personality=gnu", "m.o", "./liba.so", "./libb.so", "-o", "out"]);
    let text = run("readelf", &["-V", "out"]);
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
