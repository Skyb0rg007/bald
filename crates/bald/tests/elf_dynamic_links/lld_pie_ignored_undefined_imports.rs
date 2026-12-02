//! A PIE whose undefined references are ignored (`-z undefs`,
//! `--unresolved-symbols=ignore-all`, `--warn-unresolved-symbols`) does not
//! import the symbol in ld.lld mode, as in LLD 23; without such an option
//! ld.lld refuses the link.

use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_base::elf_tools::readelf_stdout;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_lld::{Flavor, reference_lld_path};

fn imports_missing(t: &AsmLinks) -> bool {
    let symbols = readelf_stdout(&["--dyn-syms", "-W"], &t.path("out"));
    symbols.lines().any(|line| line.split_whitespace().collect::<Vec<_>>().windows(2).any(|w| w == ["UND", "missing"]))
}

#[test]
fn ignored_undefined_references_are_not_imported_by_a_pie() {
    if !elf_x86_64_host() {
        eprintln!("skipping: needs an x86-64 Linux ELF host");
        return;
    }
    let t = AsmLinks::new();
    let object = t.obj("undefined", ".text\n.globl _start\n_start: call missing\nret\n.data\n.quad missing\n");
    let options: [&[&str]; 3] =
        [&["-z", "undefs"], &["--unresolved-symbols=ignore-all"], &["--warn-unresolved-symbols"]];
    for option in options {
        for linker in [reference_lld_path(Flavor::LdLld), t.bald("ld.lld")] {
            t.link_ok(&linker, &[&["-pie", &object][..], option].concat());
            assert!(!imports_missing(&t), "{linker:?} {option:?}");
            assert!(!t.readelf("-rW").contains("JUMP_SLOT"), "{linker:?} {option:?}");
        }
    }
    assert!(!t.link(&t.bald("ld.lld"), &["-pie", &object]).status.success());
    t.link_ok(&t.bald("ld.bfd"), &["-pie", &object, "-z", "undefs"]);
    assert!(!imports_missing(&t));
}
