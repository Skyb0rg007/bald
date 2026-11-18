#![cfg(target_os = "linux")]
//! Linker scripts and options that push addresses past the end of the
//! address space must fail with an error, not an arithmetic-overflow panic:
//! moving `.` backwards inside a section, `-Tdata` at the last address, an
//! OVERLAY load address that wraps, and a huge DATA_SEGMENT_ALIGN. A TLS
//! link through a script with `--oformat=binary` also tripped the
//! program-header count invariant in LLD mode, because headerless output
//! planned no PT_GNU_RELRO but emitted one.
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};
use std::process::Output;

const SOURCE: &str = ".globl _start\n_start: mov %fs:t@tpoff, %eax\nret\n.data\n.quad 1\n\
    .section .tdata,\"awT\",@progbits\n.globl t\nt: .long 3\n.section .note.GNU-stack,\"\",@progbits\n";

fn link(t: &TestDir, personality: &str, script: Option<&str>, extra: &[&str]) -> Output {
    let mut args = vec![personality];
    let path = t.path("s.ld");
    if let Some(script) = script {
        std::fs::write(&path, script).unwrap();
        args.extend(["-T", path.to_str().unwrap()]);
    }
    args.extend_from_slice(extra);
    t.link(&args).1
}

fn fails_cleanly(output: &Output, what: &str) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{what}: {stderr}");
    assert!(!stderr.contains("panicked") && !stderr.contains("internal error"), "{what}: {stderr}");
}

#[test]
fn wrapping_addresses_are_errors() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("t.s", SOURCE, &[]);
    for personality in ["--personality=gnu", "--personality=lld"] {
        let backwards = "SECTIONS { .text : { . += -0x1000; *(.text*) } .data : { *(.data*) } }";
        fails_cleanly(&link(&t, personality, Some(backwards), &[]), "backwards dot");
        let overlay = "SECTIONS { OVERLAY : NOCROSSREFS AT(0xffffffffffffffff) { .a { *(.text*) } } }";
        fails_cleanly(&link(&t, personality, Some(overlay), &[]), "overlay AT");
    }
    fails_cleanly(&link(&t, "--personality=lld", None, &["-Tdata=0xffffffffffffffff"]), "-Tdata");
    let dsa = ". = DATA_SEGMENT_ALIGN(0x8000000000000000, 0x8000000000000000);";
    let dsa = format!(
        "SECTIONS {{ .text : {{ *(.text*) }} {dsa} .tdata : {{ *(.tdata) }} \
         . = DATA_SEGMENT_RELRO_END(0, .); .data : {{ *(.data) }} . = DATA_SEGMENT_END(.); }}"
    );
    fails_cleanly(&link(&t, "--personality=gnu", Some(&dsa), &[]), "DATA_SEGMENT_ALIGN");
    let binary = link(&t, "--personality=lld", Some("SECTIONS { .text : { *(.text*) } }"), &["--oformat=binary"]);
    assert!(binary.status.success(), "{}", String::from_utf8_lossy(&binary.stderr));
}
