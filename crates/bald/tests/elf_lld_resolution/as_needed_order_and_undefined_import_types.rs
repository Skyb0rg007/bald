//! `--as-needed` libraries' `DT_NEEDED` order and retention, and the types
//! of undefined `.dynsym` imports, compared with LLD 23.

use bald_test_support_base::elf_tools::readelf_stdout;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::have;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::collections::BTreeMap;
use std::path::PathBuf;

fn setup() -> Option<(AsmLinks, [PathBuf; 2])> {
    if !have(&["clang"]) {
        return None;
    }
    let t = AsmLinks::new();
    let linkers = [reference_lld_path(Flavor::LdLld), t.bald("ld.lld")];
    Some((t, linkers))
}

fn read(t: &AsmLinks, flags: &[&str]) -> String {
    readelf_stdout(flags, &t.path("image"))
}

#[test]
fn lld_repeated_as_needed_library_keeps_its_first_position() {
    let Some((t, linkers)) = setup() else { return };
    let first = t.obj("first", ".globl _start\n.text\n_start: call a@PLT\nret\n");
    for name in ["a", "b"] {
        let object = t.obj(name, &format!(".text\n.globl {name}\n.type {name},@function\n{name}: ret\n"));
        let library = format!("{name}.so");
        t.link_to_ok(&linkers[0], &library, &["-shared", "-soname", &library, &object], false);
    }
    for linker in &linkers {
        t.link_to_ok(linker, "image", &["--as-needed", "b.so", &first, "a.so", "--no-as-needed", "b.so"], false);
        let dynamic = read(&t, &["-dW"]);
        let needed: Vec<_> =
            dynamic.lines().filter_map(|row| row.split("Shared library: [").nth(1)?.split(']').next()).collect();
        assert_eq!(needed, ["b.so", "a.so"], "{}", linker.display());
    }
}

#[test]
fn lld_common_does_not_retain_an_as_needed_provider() {
    let Some((t, linkers)) = setup() else { return };
    let provider = t.obj(
        "common-provider",
        ".text\n.globl foo\n.type foo,@function\nfoo:ret\n\
         .data\n.globl common\n.type common,@object\n.size common,4\ncommon:.long 9\n",
    );
    t.link_to_ok(&linkers[0], "provider.so", &["-shared", &provider], false);
    let main = t.obj(
        "common-consumer",
        ".text\n.globl _start\n.weak foo\n_start: mov foo@GOTPCREL(%rip),%rax\nret\n.comm common,4,4\n",
    );
    for linker in &linkers {
        t.link_to_ok(linker, "image", &["--as-needed", "provider.so", &main], false);
        assert!(!read(&t, &["-dW"]).contains("NEEDED"), "{}", linker.display());
        t.link_to_ok(linker, "image", &["--as-needed", "-u", "foo", "provider.so", &main], false);
        assert!(read(&t, &["-dW"]).contains("provider.so"), "a real strong request retains the library");
    }
}

#[test]
fn lld_undefined_imports_take_their_type_from_the_first_declaration() {
    let Some((t, linkers)) = setup() else { return };
    let observer = t.obj(
        "observer",
        ".globl orphan,weak_orphan\n.type orphan,@function\n\
         .type weak_orphan,@function\n.text\n.globl anchor\nanchor: ret\n",
    );
    t.link_to_ok(&linkers[0], "observer.so", &["-shared", &observer], false);
    let main = t.obj(
        "main",
        ".text\n.globl _start\n_start: mov weak_orphan@GOTPCREL(%rip),%rax\nret\n.globl orphan\n\
         .type orphan,@object\n.weak weak_orphan\n",
    );
    for (inputs, orphan, weak_orphan) in
        [(["observer.so", &main], "FUNC", "FUNC"), ([&main, "observer.so"], "OBJECT", "NOTYPE")]
    {
        for linker in &linkers {
            t.link_to_ok(linker, "image", &[&["--allow-shlib-undefined"], &inputs[..]].concat(), false);
            let rows = read(&t, &["--dyn-syms", "-W"]);
            let types: BTreeMap<_, _> = rows
                .lines()
                .map(|row| row.split_whitespace().collect::<Vec<_>>())
                .filter(|row| row.len() == 8 && row[6] == "UND" && ["orphan", "weak_orphan"].contains(&row[7]))
                .map(|row| (row[7], row[3]))
                .collect();
            let expected = BTreeMap::from([("orphan", orphan), ("weak_orphan", weak_orphan)]);
            assert_eq!(types, expected, "{} {inputs:?}:\n{rows}", linker.display());
        }
    }
}
