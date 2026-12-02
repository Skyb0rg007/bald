#![cfg(target_os = "linux")]
use bald_test_support_base::{
    bald_bfd_executable,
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
    bald_test_support_lld::stage_elf_linker(bald_bfd_executable(), &ld).unwrap();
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
    bald_test_support_lld::stage_elf_linker(bald_bfd_executable(), &ld).unwrap();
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

#[test]
fn a_sole_destination_still_routes_orphans_and_inputs_of_a_replacing_script() {
    let t = TestDir::new();
    assemble(
        &t,
        "entry",
        ".section .text.hot.entry,\"ax\"\n.globl _start\n_start: ret\n.section fastpath,\"ax\"\n.globl hot\nhot: ret\n",
    );
    std::fs::write(t.path("order"), ".text : { *(.text.hot.entry) *(fastpath) }\n").unwrap();
    std::fs::write(t.path("base"), "SECTIONS { . = 0x10000; .text : { } }\n").unwrap();
    let ld = t.path("ld");
    bald_test_support_lld::stage_elf_linker(bald_bfd_executable(), &ld).unwrap();
    for (args, patterns, captures_orphan) in [
        (vec![], "*(.text.hot.entry) *(fastpath)", true),
        (vec!["-T", "base"], "*(.text.hot.entry)", false),
        (vec!["-z", "keep-text-section-prefix"], "*(.text.hot.entry)", false),
        (vec![], "*(.text.hot.*)", false),
        (vec!["-z", "keep-text-section-prefix"], "*(.text.hot.*)", false),
    ] {
        std::fs::write(t.path("order"), format!(".text : {{ {patterns} }}\n")).unwrap();
        output_ok(
            Command::new(&ld).current_dir(t.dir.path()).env("BALD_CACHE", "0").args(&args).args([
                "entry.o",
                "--section-ordering-file=order",
                "-o",
                "out",
            ]),
            "single destination link",
        );
        let headers = output_ok(Command::new("readelf").current_dir(t.dir.path()).args(["-SW", "out"]), "headers");
        let headers = String::from_utf8_lossy(&headers.stdout);
        assert!(headers.contains(" .text "), "{args:?}");
        assert!(!headers.contains(" .text.hot.entry ") && !headers.contains(" .text.hot "), "{args:?}");
        assert_eq!(headers.contains(" fastpath "), !captures_orphan, "{args:?}");
    }
}
