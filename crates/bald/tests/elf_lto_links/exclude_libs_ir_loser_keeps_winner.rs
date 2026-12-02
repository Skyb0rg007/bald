#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
//! An archive member compiled to IR that loses `v` and `f` to a first
//! definition does not hide that winner under `--exclude-libs=ALL`.

use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::have;
use bald_test_support_lld::{Flavor, reference_lld_path};

#[test]
fn excluded_ir_archive_loser_does_not_hide_the_winner() {
    if !elf_x86_64_host() || !have(&["clang", "llvm-ar", "readelf"]) {
        eprintln!("skipping: needs clang, llvm-ar and readelf on an x86-64 Linux ELF host");
        return;
    }
    let t = AsmLinks::new();
    let linkers = [(reference_lld_path(Flavor::LdLld), true), (t.bald("ld.lld"), true), (t.bald("ld.bfd"), false)];
    for native in [false, true] {
        for strong in [false, true] {
            let weak = if strong { "" } else { "__attribute__((weak)) " };
            let lto: &[&str] = if native { &[] } else { &["-flto"] };
            let first = t.compile(
                "clang",
                "first.c",
                &[&["--target=x86_64-linux-gnu", "-O1", "-fPIC"], lto].concat(),
                &format!("{weak}int v=60; int f(void){{return 1;}}"),
            );
            let member = t.compile(
                "clang",
                "member.c",
                &["--target=x86_64-linux-gnu", "-O1", "-fPIC", "-flto"],
                "__attribute__((weak)) int v=260; __attribute__((weak)) int f(void){return 2;} \
                 int api2(void){return v+f();}",
            );
            // LLVM's archiver indexes the bitcode even when the host GNU ar
            // has no compatible LTO plugin.
            let _ = std::fs::remove_file(t.path("lib.a"));
            t.tool("llvm-ar", &["rcs", "lib.a", &member]);
            for (linker, exported) in &linkers {
                let args = [&first, "lib.a", "-m", "elf_x86_64", "-shared", "-u", "api2", "--exclude-libs=ALL"];
                t.link_ok(linker, &args);
                let symbols = t.readelf("--dyn-syms");
                let names: Vec<&str> = symbols.lines().filter_map(|line| line.split_whitespace().last()).collect();
                let what = (native, strong, linker);
                assert_eq!(names.contains(&"v"), *exported, "{what:?}\n{symbols}");
                assert_eq!(names.contains(&"f"), *exported, "{what:?}\n{symbols}");
                assert!(!names.contains(&"api2"), "{what:?}\n{symbols}");
            }
        }
    }
}
