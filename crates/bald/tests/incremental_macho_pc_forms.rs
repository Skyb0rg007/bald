//! PC-derived values must follow physical bodies when growth needs a new slot.
#![cfg(unix)]
use bald_test_support_base::bald_executable;
use bald_test_support_macho::image::{le64, read_at_vmaddr, symbol_table};
use bald_test_support_macho::macho::{Md, assert_success, have_tools};
use std::process::Command;

#[test]
fn local_call_stack_loads_follow_physical_bodies() {
    exercise(
        "x86_64",
        "call 1f\n1: movq (%rsp),%rax\naddq $8,%rsp\nsubq $5,%rax\nretq",
    );
}

#[test]
fn arm64_page_addresses_follow_physical_bodies() {
    exercise("arm64", "adrp x0,0\nret");
}

#[test]
fn arm64_link_register_addresses_follow_physical_bodies() {
    exercise(
        "arm64",
        "mov x9,x30\nbl 1f\n1: sub x0,x30,#8\nmov x30,x9\nret",
    );
}

fn exercise(arch: &str, capture: &str) {
    if !have_tools() {
        eprintln!("skipping: LLVM Mach-O tools unavailable");
        return;
    }
    for introduce in [false, true] {
        exercise_sequence(arch, capture, introduce);
    }
}

fn exercise_sequence(arch: &str, capture: &str, introduce: bool) {
    let t = Md::new();
    let arm = arch == "arm64";
    let triple = format!("{arch}-apple-macos11");
    let compile = |name, source: &str| t.cc_for(&triple, name, source);
    compile(
        "anchor.s",
        ".text\n.globl _anchor\n_anchor: ret\n.space 65536\n.subsections_via_symbols\n",
    );
    compile(
        "caller.s",
        &format!(
            ".text\n.globl _caller\n_caller: {} _helper\n\
             .data\n.globl _ptr\n_ptr: .quad _helper\n.subsections_via_symbols\n",
            if arm { "b" } else { "jmp" },
        ),
    );
    let link = |fresh| {
        let out = Command::new(bald_executable())
            .args([
                "--no-fork",
                "--threads=1",
                "--stats",
                "--incremental",
                "-dylib",
                "-arch",
                arch,
                "-platform_version",
                "macos",
                "11",
                "11",
                "-install_name",
                "/pc-forms",
                "-no_fixup_chains",
                "-o",
            ])
            .arg(t.path(if fresh { "fresh" } else { "out" }))
            .args([t.path("helper.o"), t.path("anchor.o"), t.path("caller.o")])
            .env(
                "BALD_CACHE",
                if fresh {
                    "0".into()
                } else {
                    t.path("cache").into_os_string()
                },
            )
            .output()
            .unwrap();
        assert_success(&out, "PC-derived address link");
        String::from_utf8(out.stderr).unwrap()
    };
    let verify = |name, capture| {
        let image = std::fs::read(t.path(name)).unwrap();
        let symbols = symbol_table(&image);
        let address = |name| symbols.iter().find(|s| s.name == name).unwrap().n_value;
        let pointer = le64(&read_at_vmaddr(&image, address("_ptr"), 8).unwrap(), 0);
        assert_eq!(pointer, address("_helper"));
        let bytes = read_at_vmaddr(&image, pointer, 4).unwrap();
        let thunk = if arm {
            u32::from_le_bytes(bytes.try_into().unwrap()) & 0xfc00_0000 == 0x1400_0000
        } else {
            bytes[0] == 0xe9
        };
        if capture {
            assert!(!thunk, "PC-derived addresses must follow physical bodies");
        }
        thunk
    };
    // Cross pages as well as slots: ADRP observes the actual code page.
    // Introducing a capture after a thunk exists must retire that thunk too.
    for (step, size) in [32, 16384, 16384, 32768, 32].into_iter().enumerate() {
        let capturing = !introduce || step >= 2;
        let body = if capturing {
            capture
        } else if arm {
            "mov w0,#42\nret"
        } else {
            "mov $42,%eax\nretq"
        };
        compile(
            "helper.s",
            &format!(
                ".text\n.globl _helper\n.private_extern _helper\n_helper:\n{body}\n\
                 .space {size}-(.-_helper),0\n.subsections_via_symbols\n"
            ),
        );
        let log = link(false);
        if capturing {
            verify("out", true);
            link(true);
            verify("fresh", true);
        } else if step == 1 {
            assert!(verify("out", false), "ordinary moves must still use thunks");
            assert!(log.contains("patch-link:"), "{log}");
        }
        if !introduce && step > 0 && step != 2 {
            assert!(log.contains("patch-link:"), "{log}");
        }
        assert!(link(false).contains("null-link:"));
    }
}

/// An x86-64 patch gives a newly referenced thread variable the image
/// defines no `__thread_ptrs` cell, so its `movq _tv@TLVP(%rip)` must become
/// a `leaq` of the descriptor, as ld64 relaxes it; a `movq` would load the
/// descriptor's thunk pointer and call through its code bytes.
#[test]
fn x86_64_patched_tlv_loads_of_defined_variables_become_leaq() {
    if !have_tools() {
        eprintln!("skipping: LLVM Mach-O tools unavailable");
        return;
    }
    let sdk = bald_test_support_macho::macho::Sdk::or_stand_in();
    let t = Md::new();
    let compile = |name, source: &str| t.cc_for("x86_64-apple-macos11", name, source);
    compile(
        "main.s",
        ".text\n.globl _main\n_main: jmp _tpick\n.subsections_via_symbols\n",
    );
    let link = || {
        let out = Command::new(bald_executable())
            .args([
                "--no-fork",
                "--stats",
                "--incremental",
                "-arch",
                "x86_64",
                "-platform_version",
                "macos",
                "11",
                "11",
                "-o",
            ])
            .arg(t.path("out"))
            .args([t.path("main.o"), t.path("pick.o")])
            .args(sdk.libs())
            .env("BALD_CACHE", t.path("cache"))
            .output()
            .unwrap();
        assert_success(&out, "TLV link");
        String::from_utf8(out.stderr).unwrap()
    };
    for variable in ["_ta", "_tb"] {
        compile(
            "pick.s",
            &format!(
                ".tbss _ta$tlv$init, 4, 2\n.tbss _tb$tlv$init, 4, 2\n\
                 .section __DATA,__thread_vars,thread_local_variables\n\
                 .globl _ta\n_ta: .quad __tlv_bootstrap\n.quad 0\n.quad _ta$tlv$init\n\
                 .globl _tb\n_tb: .quad __tlv_bootstrap\n.quad 0\n.quad _tb$tlv$init\n\
                 .text\n.globl _tpick\n_tpick: movq {variable}@TLVP(%rip), %rdi\n\
                 callq *(%rdi)\n movl (%rax), %eax\n retq\n.subsections_via_symbols\n"
            ),
        );
        let log = link();
        let image = std::fs::read(t.path("out")).unwrap();
        let symbols = symbol_table(&image);
        let address = |name| symbols.iter().find(|s| s.name == name).unwrap().n_value;
        let tpick = address("_tpick");
        let code = read_at_vmaddr(&image, tpick, 7).unwrap();
        let target = (tpick + 7).wrapping_add_signed(i64::from(i32::from_le_bytes(
            code[3..7].try_into().unwrap(),
        )));
        // Through a `__thread_ptrs` cell, or the descriptor itself by `leaq`.
        if code[1] == 0x8d {
            assert_eq!(target, address(variable), "{log}");
        } else {
            assert_eq!(code[1], 0x8b, "{code:x?}");
            assert_ne!(target, address(variable), "movq of the descriptor:\n{log}");
        }
        if variable == "_tb" {
            assert!(log.contains("patch-link:"), "{log}");
        }
    }
}
