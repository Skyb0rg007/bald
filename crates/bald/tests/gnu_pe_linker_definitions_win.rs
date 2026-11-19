//! GNU ld 2.44 PE: a definition the linker makes is final before archive
//! members are chosen or collected.
//! - A script assignment outside output sections (not PROVIDE) defines its
//!   name, so no archive member is extracted to define it.
//! - `--gc-sections` never keeps the archive copy of a runtime list the
//!   script defines (libgcc's `.bss` `__CTOR_LIST__`).
#![cfg(target_os = "linux")]

use bald_test_support_pe::pe::{P, has, tools};
use std::process::Command;

fn available() -> bool {
    tools() && has("x86_64-w64-mingw32-as") && has("ar")
}

fn run(t: &P, program: &str, args: &[&str]) -> std::process::Output {
    let output = Command::new(program).env("BALD_CACHE", "0").current_dir(t.dir.path()).args(args).output().unwrap();
    assert!(output.status.success(), "{program} {args:?}: {}", String::from_utf8_lossy(&output.stderr));
    output
}

fn assemble(t: &P, name: &str, source: &str) {
    std::fs::write(t.path(&format!("{name}.s")), source).unwrap();
    run(t, "x86_64-w64-mingw32-as", &[&format!("{name}.s"), "-o", &format!("{name}.o")]);
}

fn gnu_ld(t: &P, args: &[&str]) {
    let bald = bald_test_support_base::bald_executable();
    let mut all = vec!["--no-fork", "--personality=gnu", "-m", "i386pep", "-e", "start"];
    all.extend_from_slice(args);
    run(t, bald.to_str().unwrap(), &all);
}

fn section_names(t: &P, image: &str) -> Vec<String> {
    let bytes = std::fs::read(t.path(image)).unwrap();
    let word = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
    let half = |at: usize| usize::from(u16::from_le_bytes([bytes[at], bytes[at + 1]]));
    let coff = word(0x3c) + 4;
    let table = coff + 20 + half(coff + 16);
    (0..half(coff + 2))
        .map(|index| String::from_utf8_lossy(&bytes[table + index * 40..][..8]).trim_end_matches('\0').to_string())
        .collect()
}

#[test]
fn gnu_pe_script_assignment_does_not_extract_a_member_defining_it() {
    if !available() {
        return;
    }
    let t = P::new();
    assemble(&t, "a", ".text\n.globl start\nstart: movq foo(%rip), %rax\nret\n");
    assemble(&t, "m", ".data\n.globl foo\nfoo: .quad 1\n.globl bar\nbar: .quad 7\n");
    run(&t, "ar", &["rcs", "libm.a", "m.o"]);
    let sections = "SECTIONS\n{\n  .text __image_base__ + __section_alignment__ : { *(.text) }\n  \
                    .data BLOCK(__section_alignment__) : { *(.data) }\n}\n";
    std::fs::write(t.path("def.x"), format!("foo = ADDR(.text);\n{sections}")).unwrap();
    gnu_ld(&t, &["-T", "def.x", "a.o", "libm.a", "-o", "def.exe"]);
    assert!(!section_names(&t, "def.exe").contains(&".data".to_string()), "m.o was extracted");
    // PROVIDE defines only what nothing else does: the member is extracted.
    std::fs::write(t.path("provide.x"), format!("PROVIDE (foo = ADDR(.text));\n{sections}")).unwrap();
    gnu_ld(&t, &["-T", "provide.x", "a.o", "libm.a", "-o", "provide.exe"]);
    assert!(section_names(&t, "provide.exe").contains(&".data".to_string()));
}

#[test]
fn gnu_pe_gc_drops_the_archive_copy_of_a_linker_runtime_list() {
    if !available() {
        return;
    }
    let t = P::new();
    assemble(&t, "a", ".text\n.globl start\nstart: leaq __CTOR_LIST__(%rip), %rax\nret\n");
    assemble(&t, "c", ".bss\n.globl __CTOR_LIST__\n__CTOR_LIST__: .space 0x100\n");
    run(&t, "ar", &["rcs", "libc.a", "c.o"]);
    gnu_ld(&t, &["--gc-sections", "a.o", "libc.a", "-o", "gc.exe"]);
    assert!(!section_names(&t, "gc.exe").contains(&".bss".to_string()));
    gnu_ld(&t, &["a.o", "libc.a", "-o", "kept.exe"]);
    assert!(section_names(&t, "kept.exe").contains(&".bss".to_string()));
}
