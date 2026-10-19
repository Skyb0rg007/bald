//! A local call/pop computes the physical function address without a relocation.
#![cfg(unix)]
use bald_test_support_base::bald_executable;
use bald_test_support_macho::image::{le64, read_at_vmaddr, symbol_table};
use bald_test_support_macho::macho::{Md, assert_success, have_tools};
use std::process::Command;

#[test]
fn x86_call_pop_self_addresses_agree_with_external_function_pointers() {
    if !have_tools() {
        eprintln!("skipping: LLVM Mach-O tools unavailable");
        return;
    }
    exercise(false, false, false);
    exercise(true, false, false);
}

#[test]
fn x86_call_over_inline_data_preserves_self_addresses() {
    if !have_tools() {
        eprintln!("skipping: LLVM Mach-O tools unavailable");
        return;
    }
    exercise(false, true, false);
}

#[test]
fn self_addresses_in_sections_without_pure_instruction_flags_are_preserved() {
    if !have_tools() {
        eprintln!("skipping: LLVM Mach-O tools unavailable");
        return;
    }
    exercise(false, false, true);
}

fn exercise(introduce: bool, distant: bool, mixed: bool) {
    let t = Md::new();
    let object = |name, source: &str| {
        t.cc_for("x86_64-apple-macos11", name, source);
    };
    object(
        "anchor.s",
        &format!(
            "{}\n.globl _anchor\n_anchor: retq\n.space 8192\n.subsections_via_symbols\n",
            if mixed {
                ".section __TEXT,__mixed,regular,pure_instructions"
            } else {
                ".text"
            }
        ),
    );
    object(
        "caller.s",
        ".text\n.globl _caller\n_caller: jmp _helper\n.data\n.globl _ptr\n_ptr: .quad _helper\n.subsections_via_symbols\n",
    );
    let link = |fresh| {
        let output = Command::new(bald_executable())
            .args([
                "--no-fork",
                "--threads=1",
                "--stats",
                "--incremental",
                "-dylib",
                "-arch",
                "x86_64",
                "-platform_version",
                "macos",
                "11",
                "11",
                "-install_name",
                "/pc-capture",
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
        assert_success(&output, "call/pop self-address link");
        String::from_utf8(output.stderr).unwrap()
    };
    let verify = |name, log: &str, capture: bool| {
        let image = std::fs::read(t.path(name)).unwrap();
        let symbols = symbol_table(&image);
        let address = |name| symbols.iter().find(|s| s.name == name).unwrap().n_value;
        let pointer = le64(&read_at_vmaddr(&image, address("_ptr"), 8).unwrap(), 0);
        let first = read_at_vmaddr(&image, pointer, 5).unwrap();
        let body = if first[0] == 0xe9 {
            pointer
                .wrapping_add(5)
                .wrapping_add_signed(i64::from(i32::from_le_bytes(
                    first[1..].try_into().unwrap(),
                )))
        } else {
            pointer
        };
        if !capture {
            return pointer != body;
        }
        // call next; pop %rax; sub $5,%rax returns exactly `body`.
        assert_eq!(
            read_at_vmaddr(&image, body, if distant { 19 } else { 11 }).unwrap(),
            if distant {
                vec![
                    0xe8, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x58, 0x48, 0x83, 0xe8, 5, 0xc3,
                ]
            } else {
                vec![0xe8, 0, 0, 0, 0, 0x58, 0x48, 0x83, 0xe8, 5, 0xc3]
            }
        );
        assert_eq!(
            pointer, body,
            "self-address and function pointer disagree: {log}"
        );
        false
    };
    for (step, nops) in [2, 160, 400, 2].into_iter().enumerate() {
        let capture = !introduce || step >= 2;
        object(
            "helper.s",
            &format!(
                "{}\n.globl _helper\n.private_extern _helper\n_helper: {}\n{}.subsections_via_symbols\n",
                if mixed {
                    ".section __TEXT,__mixed,regular"
                } else {
                    ".text"
                },
                if capture {
                    if distant {
                        "call 1f\n.quad 0\n1: popq %rax\nsubq $5,%rax\nretq"
                    } else {
                        "call 1f\n1: popq %rax\nsubq $5,%rax\nretq"
                    }
                } else {
                    // The CALL has a zero placeholder too, followed by a POP,
                    // but its relocation proves it is not a local PC capture.
                    "call _anchor\npopq %rax\npushq %rax\nmov $42,%eax\nretq"
                },
                "nop\n".repeat(nops)
            ),
        );
        let log = link(false);
        let thunk = verify("out", &log, capture);
        if introduce && step == 1 {
            assert!(
                thunk,
                "ordinary function moves must still allow entry thunks: {log}"
            );
        }
        if step > 0 {
            assert!(log.contains("patch-link:"), "{log}");
        }
        link(true);
        verify("fresh", "fresh link", capture);
        assert!(link(false).contains("null-link:"));
    }
}
