#![cfg(target_os = "linux")]
//! `--separate-debug-file` appends a `.gnu_debuglink` naming the new debug
//! file. An input's own `.gnu_debuglink` (from a `-r` link that also split
//! its debug info) stayed in front of it, so gdb loaded the stale file.
//! bfd's other debugging sections (`.line`, `.debug`) also stayed.
use bald_test_support_base::bald_bfd_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use bald_test_support_base::elf_tools::readelf_stdout;
use std::process::Command;

#[test]
fn the_output_keeps_only_its_own_debuglink() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let a = t.obj("a.c", "int helper(int x) { return x + 1; }\n", &["-g"]);
    let b = t.obj(
        "b.s",
        ".text\n.globl _start\n_start: ret\n.section .line,\"\",@progbits\n.byte 1\n.section .debugfoo,\"\",@progbits\n.byte 2\n",
        &[],
    );
    for personality in ["ld.bfd", "ld.lld"] {
        let partial = t.path("ab.o");
        output_ok(
            Command::new(bald_bfd_executable())
                .env("BALD_CACHE", "0")
                .args(["-flavor", personality, "-r", "--separate-debug-file", "-o"])
                .arg(&partial)
                .args([&a, &b]),
            "bald -r",
        );
        let exe = t.path("prog");
        output_ok(
            Command::new(bald_bfd_executable())
                .env("BALD_CACHE", "0")
                .args(["-flavor", personality, "--separate-debug-file", "-o"])
                .arg(&exe)
                .arg(&partial),
            "bald",
        );
        let sections = readelf_stdout(&["-SW"], &exe);
        assert_eq!(sections.matches(".gnu_debuglink").count(), 1, "{personality}:\n{sections}");
        assert!(!sections.contains(" .line ") && !sections.contains(" .debugfoo "), "{personality}:\n{sections}");
        let link = readelf_stdout(&["-p", ".gnu_debuglink"], &exe);
        assert!(link.contains("prog.dbg"), "{link}");
    }
}
