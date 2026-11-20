//! GNU ld 2.44's `--output-def` repeats the input `.def`'s DESCRIPTION,
//! VERSION, STACKSIZE/HEAPSIZE and SECTIONS statements in pe-dll.c's
//! format, between the LIBRARY line and EXPORTS.
#![cfg(target_os = "linux")]

use bald_test_support_pe::pe::{P, has, tools};
use std::process::Command;

#[test]
fn gnu_pe_output_def_repeats_def_statements() {
    if !tools() || !has("x86_64-w64-mingw32-as") {
        return;
    }
    let t = P::new();
    std::fs::write(t.path("e.s"), ".text\n.globl f1\nf1: ret\n.data\n.long 1\n").unwrap();
    let assembled = Command::new("x86_64-w64-mingw32-as").current_dir(t.dir.path()).args(["e.s", "-o", "e.o"]).status();
    assert!(assembled.unwrap().success());
    std::fs::write(
        t.path("e.def"),
        "LIBRARY e.dll\nVERSION 4\nDESCRIPTION \"a b;c\"\nHEAPSIZE 0x2000,0x100\nSECTIONS\n  \".data\" SHARED WRITE READ\n  \
         \".text\" EXECUTE READ\nEXPORTS\n  f1\n",
    )
    .unwrap();
    let output = Command::new(bald_test_support_base::bald_executable())
        .env("BALD_CACHE", "0")
        .current_dir(t.dir.path())
        .args(["--no-fork", "--personality=gnu", "-m", "i386pep", "--shared", "e.o", "e.def"])
        .args(["-o", "e.dll", "--output-def", "out.def"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    // ld 2.44's file for the same inputs.
    let expected = "LIBRARY \"e.dll\" BASE=0x180000000\nDESCRIPTION \"a b;c\"\nVERSION 4.0\n\nHEAPSIZE 0x2000,0x100\n\n\
                    SECTIONS\n\n    .data READ WRITE SHARED\n    .text READ EXECUTE\nEXPORTS\n    f1 @1\n";
    assert_eq!(std::fs::read_to_string(t.path("out.def")).unwrap(), expected);
}
