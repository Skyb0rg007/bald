#![cfg(target_os = "linux")]
use bald_test_support_base::{
    bald_executable,
    elf_core::{TestDir, output_ok},
};
use std::process::Command;

fn assemble(t: &TestDir, name: &str, text: &str) {
    std::fs::write(t.path(&format!("{name}.s")), text).unwrap();
    output_ok(
        Command::new("clang").current_dir(t.dir.path()).args(["-c", &format!("{name}.s"), "-o", &format!("{name}.o")]),
        "assemble",
    );
}

#[test]
fn parallel_fragment_routing_keeps_overflow_names_and_captures_orphans() {
    let t = TestDir::new();
    let mut source = String::new();
    for i in 0..8300 {
        source.push_str(&format!(".section filler{i},\"\"\n.byte 0\n"));
    }
    source.push_str(".text\n.globl _start\n_start: ret\n.section fastpath,\"ax\"\n.globl hot\nhot: ret\n.section hotvars,\"aw\"\n.quad 7\n");
    assemble(&t, "parallel", &source);
    std::fs::write(t.path("order"), ".text : { *(fastpath) }\n.data : { *(hotvars) }\n").unwrap();
    let ld = t.path("ld");
    std::os::unix::fs::symlink(bald_executable(), &ld).unwrap();
    output_ok(
        Command::new(ld).current_dir(t.dir.path()).env("BALD_CACHE", "0").args([
            "parallel.o",
            "--section-ordering-file=order",
            "-o",
            "out",
        ]),
        "parallel link",
    );
    let headers = output_ok(Command::new("readelf").current_dir(t.dir.path()).args(["-SW", "out"]), "headers");
    let headers = String::from_utf8_lossy(&headers.stdout);
    assert!(!headers.contains(" fastpath ") && !headers.contains(" hotvars "));
    let nm = output_ok(Command::new("nm").current_dir(t.dir.path()).args(["-n", "out"]), "symbols");
    assert_eq!(
        String::from_utf8_lossy(&nm.stdout).lines().find(|l| l.contains(" T ")).unwrap().split_whitespace().last(),
        Some("hot")
    );
}

#[test]
fn mergeable_fragment_input_is_routed_before_packing_and_gc_keeps_its_live_reference() {
    let t = TestDir::new();
    assemble(
        &t,
        "strings",
        ".text\n.globl _start\n_start: lea message(%rip), %rax\nret\n.section hotstrings,\"aMS\",@progbits,1\nmessage: .asciz \"hello\"\n",
    );
    std::fs::write(t.path("order"), ".rodata : { strings.o(hotstrings) }\n.tdata : { *(.tdata) }\n").unwrap();
    let ld = t.path("ld");
    std::os::unix::fs::symlink(bald_executable(), &ld).unwrap();
    output_ok(
        Command::new(ld).current_dir(t.dir.path()).env("BALD_CACHE", "0").args([
            "strings.o",
            "--gc-sections",
            "--section-ordering-file=order",
            "-o",
            "out",
        ]),
        "mergeable input link",
    );
    let headers = output_ok(Command::new("readelf").current_dir(t.dir.path()).args(["-SW", "out"]), "headers");
    let headers = String::from_utf8_lossy(&headers.stdout);
    assert!(headers.contains(" .rodata "));
    assert!(!headers.contains(" hotstrings ") && !headers.contains(" .tdata "));
}
