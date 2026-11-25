#![cfg(target_os = "linux")]
//! GNU ld ends the last FILE scope with an empty-named STT_FILE before the
//! linker's local symbols only when it wrote some FILE symbol
//! (`filesym_count`): inputs without `.file` get none.

use crate::support::Dir;

fn empty_file_symbols(dir: &Dir, source: &str) -> usize {
    dir.assemble("s", source);
    dir.link("gnu", &["-shared", "s.o", "-o", "out.so"]);
    let text = dir.readelf(&["-sW", "out.so"]);
    let symtab = &text[text.find("'.symtab'").expect(&text)..];
    symtab.lines().filter(|line| line.contains(" FILE ") && line.trim_end().ends_with("ABS")).count()
}

#[test]
fn gnu_empty_file_symbol_only_after_file_symbols() {
    let dir = Dir::new("bald-empty-file-sym");
    // Without `.file`, as writes no FILE symbol, and no local symbol here
    // makes bald name the file: `_DYNAMIC` alone is linker-made.
    assert_eq!(empty_file_symbols(&dir, ".globl f\nf: ret\n"), 0);
    assert_eq!(empty_file_symbols(&dir, ".file \"s.c\"\n.globl f\nf: ret\n"), 1);
}
