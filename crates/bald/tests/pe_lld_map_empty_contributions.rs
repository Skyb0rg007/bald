#![cfg(target_os = "linux")]
//! lld-link's `/MAP` section table lists one run per contiguous same-name
//! group. An object's empty `.data` at the offset where another object's
//! `.bss` starts sorted after it, so bald split `.data` and `.bss` into
//! extra runs, as every link against MinGW import libraries does.
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok};
use bald_test_support_base::elf_tools::available;
use std::process::Command;

#[test]
fn empty_contributions_do_not_split_map_runs() {
    if !available("clang") {
        eprintln!("skipping: clang required");
        return;
    }
    let t = TestDir::new();
    std::fs::write(t.path("a.s"), ".text\n.globl mainx\nmainx: ret\n.data\n.long 1\n.bss\n.zero 16\n").unwrap();
    std::fs::write(t.path("b.s"), ".text\n.globl f\nf: ret\n.data\n.bss\n").unwrap();
    for name in ["a", "b"] {
        output_ok(
            Command::new("clang").current_dir(t.dir.path()).args([
                "--target=x86_64-pc-windows-msvc",
                "-c",
                &format!("{name}.s"),
                "-o",
                &format!("{name}.obj"),
            ]),
            "clang",
        );
    }
    output_ok(
        Command::new(bald_executable()).env("BALD_CACHE", "0").current_dir(t.dir.path()).args([
            "-flavor",
            "link",
            "/entry:mainx",
            "/subsystem:console",
            "a.obj",
            "b.obj",
            "/out:b.exe",
            "/map:b.map",
        ]),
        "bald",
    );
    let map = std::fs::read_to_string(t.path("b.map")).unwrap();
    let table: Vec<&str> = map
        .lines()
        .skip_while(|line| !line.contains("Start         Length"))
        .skip(1)
        .take_while(|line| !line.trim().is_empty())
        .collect();
    assert_eq!(table.len(), 3, "{map}");
    assert!(table[1].contains("00000004H .data") && table[2].contains("00000010H .bss"), "{map}");
}
