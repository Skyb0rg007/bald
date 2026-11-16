#![cfg(target_os = "linux")]
//! GNU ld keeps a COMMON's size and object type when a definition that
//! has neither (`a: .long 42`, no `.type`/`.size`) replaces it. bald
//! exported such a symbol as a 0-byte NOTYPE, so an executable's copy
//! relocation of it copied nothing and the program read 0, not 42.
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use bald_test_support_base::elf_tools::readelf_stdout;
use std::process::Command;

#[test]
fn an_overridden_common_keeps_its_size_and_type_in_dynsym() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let common = t.obj("c.s", ".comm a,4,4\n", &[]);
    let definition = t.obj("d.s", ".globl a\n.data\n.p2align 3\na: .long 42\n", &[]);
    for (name, inputs) in [("one", [&common, &definition]), ("two", [&definition, &common])] {
        let library = t.path(&format!("lib{name}.so"));
        output_ok(
            Command::new(bald_executable())
                .env("BALD_CACHE", "0")
                .args(["--personality=gnu", "-shared", "-o"])
                .arg(&library)
                .args(inputs),
            "bald -shared",
        );
        let symbols = readelf_stdout(&["--dyn-syms", "-W"], &library);
        let line = symbols.lines().find(|line| line.ends_with(" a")).unwrap_or_else(|| panic!("{symbols}"));
        let fields: Vec<&str> = line.split_whitespace().collect();
        assert_eq!((fields[2], fields[3]), ("4", "OBJECT"), "{name}: {line}");
    }
}
