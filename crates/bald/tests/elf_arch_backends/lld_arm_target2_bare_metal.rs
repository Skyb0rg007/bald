#![cfg(target_os = "linux")]
//! LLD's `--target2` default is `got-rel` whatever `-m` names; GNU ld's
//! bare-metal `armelf` emulation makes it `rel`. bald's LLD personality
//! applied GNU's bare-metal default under `-m armelf`, so R_ARM_TARGET2
//! words (C++ typeinfo in .ARM.extab) were PC-relative, with no GOT slot.
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok};
use bald_test_support_base::elf_tools::{available, readelf_stdout};
use std::process::Command;

#[test]
fn lld_target2_is_got_relative_under_armelf() {
    if !available("clang") {
        eprintln!("skipping: clang required");
        return;
    }
    let t = TestDir::new();
    std::fs::write(
        t.path("a.s"),
        ".syntax unified\n.text\n.globl _start\n_start: bx lr\n.data\n.word sym(target2)\n.data\n.globl sym\nsym: .word 1\n",
    )
    .unwrap();
    output_ok(
        Command::new("clang").current_dir(t.dir.path()).args([
            "--target=armv7a-linux-gnueabihf",
            "-c",
            "a.s",
            "-o",
            "a.o",
        ]),
        "clang",
    );
    let out = t.path("out");
    output_ok(
        Command::new(bald_executable())
            .env("BALD_CACHE", "0")
            .args(["--personality=lld", "-m", "armelf"])
            .arg(t.path("a.o"))
            .arg("-o")
            .arg(&out),
        "bald",
    );
    let sections = readelf_stdout(&["-SW"], &out);
    assert!(sections.contains(" .got "), "TARGET2 takes a GOT slot:\n{sections}");
}
