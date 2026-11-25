#![cfg(target_os = "linux")]
//! lld's `-y` reports a common as "common definition of", reports again
//! ("definition of") when it turns commons into `.bss` at the end, skips a
//! shared definition a common already holds, and traces a shared library's
//! own undefined references. LLD-mode bald printed "definition of" for
//! commons and nothing for shared-library references.
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};

#[test]
fn trace_lines_follow_lld() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let lib = t.obj(
        "l.s",
        ".globl libf, cmn\n.type libf,@function\nlibf: jmp nowhere@PLT\n.data\n.type cmn,@object\n.size cmn,4\ncmn: .long 1\n\
         .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let library = t.path("libu.so");
    let library = library.to_str().unwrap();
    t.link_ok(&["--personality=lld", "-shared", lib.to_str().unwrap(), "-o", library]);
    let main = t.obj(
        "t.s",
        ".comm cmn,4,4\n.globl _start\n_start: call libf@PLT\nret\n.section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let output = std::process::Command::new(bald_test_support_base::bald_executable())
        .args(["--personality=lld", "-o", t.path("out").to_str().unwrap(), main.to_str().unwrap(), library])
        .args(["--allow-shlib-undefined", "-y", "cmn", "-y", "libf", "-y", "nowhere"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let lines: Vec<String> = String::from_utf8_lossy(&output.stderr)
        .lines()
        .map(|line| line.replace(&format!("{}/", t.path("").display()), "").replace(t.path("").to_str().unwrap(), ""))
        .collect();
    assert_eq!(
        lines,
        [
            "t.o: common definition of cmn",
            "t.o: reference to libf",
            "libu.so: reference to nowhere",
            "libu.so: shared definition of libf",
            "t.o: definition of cmn",
        ]
    );
}
