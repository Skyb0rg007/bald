#![cfg(target_os = "linux")]
//! GNU ld ends the last FILE scope with an empty-named STT_FILE before the
//! linker's local symbols only when it wrote some FILE symbol
//! (`filesym_count`): inputs without `.file` get none.

use bald_test_support_base::bald_executable;
use std::process::Command;

fn empty_file_symbols(dir: &std::path::Path, source: &str) -> usize {
    std::fs::write(dir.join("s.s"), source).unwrap();
    assert!(Command::new("as").current_dir(dir).args(["s.s", "-o", "s.o"]).status().unwrap().success());
    let out = Command::new(bald_executable())
        .current_dir(dir)
        .env("BALD_CACHE", "0")
        .args(["--personality=gnu", "-shared", "s.o", "-o", "out.so"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let symbols = Command::new("readelf").current_dir(dir).args(["-sW", "out.so"]).output().unwrap();
    let text = String::from_utf8(symbols.stdout).unwrap();
    let symtab = &text[text.find("'.symtab'").expect(&text)..];
    symtab.lines().filter(|line| line.contains(" FILE ") && line.trim_end().ends_with("ABS")).count()
}

#[test]
fn gnu_empty_file_symbol_only_after_file_symbols() {
    let dir = std::env::temp_dir().join(format!("bald-empty-file-sym-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    // Without `.file`, as writes no FILE symbol, and no local symbol here
    // makes bald name the file: `_DYNAMIC` alone is linker-made.
    assert_eq!(empty_file_symbols(&dir, ".globl f\nf: ret\n"), 0);
    assert_eq!(empty_file_symbols(&dir, ".file \"s.c\"\n.globl f\nf: ret\n"), 1);
}
