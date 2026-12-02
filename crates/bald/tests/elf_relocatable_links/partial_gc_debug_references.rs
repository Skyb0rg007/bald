#![cfg(target_os = "linux")]
//! `-r --gc-sections` drops the symbols of collected definitions that only
//! debug sections still reference, cold and retained, in both personalities
//! against GNU ld 2.44 and LLD, and the partial output links again.

use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_host_tools::{gnu_ld, have};
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::{Path, PathBuf};

fn setup(tools: &[&str]) -> Option<(AsmLinks, [(PathBuf, PathBuf); 2])> {
    if !elf_x86_64_host() || !have(tools) || !gnu_ld().is_file() {
        eprintln!("skipping: needs {tools:?} and GNU ld 2.44 on an x86-64 Linux ELF host");
        return None;
    }
    let t = AsmLinks::new();
    let pairs = [(gnu_ld(), t.bald("ld.bfd")), (reference_lld_path(Flavor::LdLld), t.bald("ld.lld"))];
    Some((t, pairs))
}

fn names(t: &AsmLinks, output: &str) -> Vec<String> {
    Image::read(&t.path(output)).symbol_records(false).into_keys().collect()
}

/// Link `args` with `linker` cold, warm with `--incremental`, or as given
/// for a reference; then link the partial output again with `final_args`.
fn partial(t: &AsmLinks, linker: &Path, warm: bool, args: &[&str], final_args: &[&str]) -> Vec<String> {
    let args = if warm { [args, &["--stats", "--incremental"]].concat() } else { args.to_vec() };
    t.link_to_ok(linker, "out", &args, warm);
    let symbols = names(t, "out");
    std::fs::copy(t.path("out"), t.path("partial.o")).unwrap();
    t.link_ok(linker, &[final_args, &["partial.o"]].concat());
    symbols
}

#[test]
fn collected_globals_lose_their_debug_only_symbols() {
    let Some((t, pairs)) = setup(&["gcc", "clang"]) else { return };
    let source = "int unused_var=5; int used_var=6; int main(void){return used_var;}";
    for compiler in ["gcc", "clang"] {
        let flags = ["-g", "-O1", "-fdata-sections", "-ffunction-sections"];
        let obj = t.compile(compiler, "vars.c", &flags, source);
        for (reference, bald) in &pairs {
            for (linker, warm) in [(reference, false), (bald, false), (bald, true), (bald, true)] {
                let args = ["-r", "--gc-sections", "-e", "main", &obj];
                let symbols = partial(&t, linker, warm, &args, &["-e", "main"]);
                let what = format!("{compiler} {} warm={warm}", linker.display());
                assert!(!symbols.iter().any(|name| name == "unused_var"), "{what}");
                assert!(symbols.iter().any(|name| name == "used_var"), "{what}");
            }
        }
        t.link_ok(&pairs[0].1, &["-r", &obj]);
        let image = Image::read(&t.path("out"));
        assert_ne!(image.symbol_records(false)["unused_var"].shndx, 0, "{compiler}: kept without GC");
    }
}

#[test]
fn collected_comdat_members_lose_their_debug_only_symbols() {
    let Some((t, pairs)) = setup(&["clang"]) else { return };
    let obj = t.obj(
        "groups",
        ".text\n.globl _start\n_start: ret\n.section .text.dead,\"axG\",@progbits,dead,comdat\n.globl dead\n\
         dead: ret\n.section .debug_info,\"\"\n.quad dead\n",
    );
    for (_, bald) in &pairs {
        let symbols = partial(&t, bald, false, &["-r", "--gc-sections", "-e", "_start", &obj], &[]);
        assert!(!symbols.iter().any(|name| name == "dead"), "{}", bald.display());
    }
}
