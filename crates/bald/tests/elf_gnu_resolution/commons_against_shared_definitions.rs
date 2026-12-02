//! Common symbols against shared and duplicate definitions, compared with
//! GNU ld 2.44 and LLD 23.

use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::gnu_ld;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::PathBuf;

const SHARED_VALUE: &str = ".bss\n.globl value\n.type value,@object\n.size value,64\nvalue: .zero 64\n";

fn setup() -> Option<AsmLinks> {
    if !elf_x86_64_host() {
        eprintln!("skipping: needs an x86-64 Linux ELF host");
        return None;
    }
    if !gnu_ld().is_file() {
        eprintln!("skipping: GNU ld 2.44 is not available");
        return None;
    }
    Some(AsmLinks::new())
}

fn pairs(t: &AsmLinks) -> [[PathBuf; 2]; 2] {
    [[gnu_ld(), t.bald("ld.bfd")], [reference_lld_path(Flavor::LdLld), t.bald("ld.lld")]]
}

#[test]
fn shared_definitions_size_a_common_as_the_references_do() {
    let Some(t) = setup() else { return };
    let common = t.obj("common", ".data\n.quad value\n.comm value,4,4\n.comm neighbour,4,4\n");
    for section in [".bss", ".data"] {
        for weak in [false, true] {
            let weak = if weak { ".weak value\n" } else { "" };
            let source =
                format!("{section}\n.globl value\n{weak}.type value,@object\n.size value,64\nvalue: .zero 64\n");
            let library = t.dso(&gnu_ld(), "provider", &source);
            for pair in pairs(&t) {
                t.agree(&pair, &["entry.o", &common, &library], |t| t.symbol_size("value"));
            }
        }
    }
}

#[test]
fn an_as_needed_shared_definition_sizes_a_common_as_the_references_do() {
    let Some(t) = setup() else { return };
    let common = t.obj("common", ".data\n.quad value\n.comm value,4,4\n");
    let library = t.dso(&gnu_ld(), "provider", SHARED_VALUE);
    for pair in pairs(&t) {
        t.agree(&pair, &["entry.o", &common, "--as-needed", &library], |t| {
            (t.symbol_size("value"), t.needs("provider.so"))
        });
    }
}

#[test]
fn a_non_default_visibility_common_is_sized_as_the_references_do() {
    let Some(t) = setup() else { return };
    let library = t.dso(&gnu_ld(), "provider", SHARED_VALUE);
    for visibility in ["hidden", "protected", "internal"] {
        let common = t.obj("common", &format!(".comm value,4,4\n.{visibility} value\n"));
        for pair in pairs(&t) {
            t.agree(&pair, &["entry.o", &common, &library], |t| t.symbol_size("value"));
        }
    }
}

#[test]
fn a_hidden_common_referenced_by_a_dso_is_an_error() {
    let Some(t) = setup() else { return };
    let common = t.obj("common", ".comm value,4,4\n.hidden value\n");
    let library = t.dso(&gnu_ld(), "user", ".data\n.quad value\n");
    for linker in pairs(&t).iter().flatten() {
        t.link_fails(linker, &["entry.o", &common, &library], "value");
    }
}

#[test]
fn an_ignored_muldefs_duplicate_does_not_lend_its_visibility() {
    let Some(t) = setup() else { return };
    let public = t.obj("public", ".data\n.globl value\nvalue: .quad 42\n");
    let hidden = t.obj("hidden", ".data\n.globl value\n.hidden value\nvalue: .quad 99\n");
    let library = t.dso(&gnu_ld(), "user", ".data\n.quad value\n");
    for linker in [gnu_ld(), t.bald("ld.bfd")] {
        t.link_ok(&linker, &["-z", "muldefs", "-E", "entry.o", &public, &hidden, &library]);
        assert_eq!(t.symbol("value")[4..6], ["GLOBAL", "DEFAULT"], "{}", linker.display());
    }
}
