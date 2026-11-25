#![cfg(target_os = "linux")]
//! GNU ld 2.44 lists an undefined weak symbol in a non-PIE dynamic
//! executable's `.symtab` when `.dynsym` imports it; one only an absolute
//! relocation names stays out, as in a static executable.

use crate::support::Dir;

#[test]
fn gnu_non_pie_symtab_lists_imported_undefined_weak() {
    let d = Dir::new("bald-nonpie-weak");
    d.assemble("l", ".globl f\nf: ret\n.section .note.GNU-stack,\"\",@progbits\n");
    d.assemble(
        "m",
        ".weak w, wd, wc\n.globl _start\n_start: call f\nmovq $w, %rax\nmovq wd@GOTPCREL(%rip), %rax\ncall wc\n.section .note.GNU-stack,\"\",@progbits\n",
    );
    d.link("gnu", &["-shared", "l.o", "-o", "l.so"]);
    d.link("gnu", &["-no-pie", "m.o", "./l.so", "-o", "out"]);
    let text = d.readelf(&["-sW", "out"]);
    let symtab = &text[text.find("'.symtab'").expect(&text)..];
    let undefined: Vec<&str> = symtab
        .lines()
        .filter(|line| line.split_whitespace().nth(6) == Some("UND"))
        .filter_map(|line| line.split_whitespace().nth(7))
        .collect();
    for name in ["wd", "wc", "f"] {
        assert!(undefined.contains(&name), "{name} missing: {undefined:?}");
    }
    assert!(!undefined.contains(&"w"), "{undefined:?}");
}
