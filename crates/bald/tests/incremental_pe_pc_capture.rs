//! Assembler-resolved self addresses must agree with retained function pointers.
use bald_test_support_base::bald_executable;
use bald_test_support_pe::pe::{P, assert_ok, export_rva, read_at_rva, stderr, tools};
use std::process::Command;

#[test]
fn self_addresses_do_not_return_a_function_entry_thunk() {
    if !tools() {
        return;
    }
    for (target, code) in [
        (
            "x86_64-pc-windows-msvc",
            "call 1f\n1: popq %rax\nsubq $5,%rax\nretq",
        ),
        (
            "x86_64-pc-windows-msvc",
            "call 1f\n.quad 0\n1: popq %rax\nsubq $5,%rax\nretq",
        ),
        ("x86_64-pc-windows-msvc", "leaq .Lself(%rip),%rax\nretq"),
        (
            "x86_64-pc-windows-msvc",
            "call 1f\n1: popq %r8\nmovq %r8,%rax\nsubq $5,%rax\nretq",
        ),
        (
            "i686-pc-windows-msvc",
            "call 1f\n1: popl %eax\nsubl $5,%eax\nretl",
        ),
        ("aarch64-pc-windows-msvc", "adr x0,.Lself\nret"),
        (
            "x86_64-pc-windows-msvc",
            "call anchor\npopq %rax\nsubq $5,%rax\nretq",
        ),
    ] {
        for introduce in [false, true] {
            exercise(target, code, introduce);
        }
    }
}

#[test]
fn stack_loads_of_local_return_addresses_follow_physical_bodies() {
    if !tools() {
        return;
    }
    for (target, code) in [
        (
            "x86_64-pc-windows-msvc",
            "call 1f\n1: movq (%rsp),%rax\naddq $8,%rsp\nsubq $5,%rax\nretq",
        ),
        (
            "i686-pc-windows-msvc",
            "call 1f\n1: movl (%esp),%eax\naddl $4,%esp\nsubl $5,%eax\nretl",
        ),
    ] {
        for introduce in [false, true] {
            exercise(target, code, introduce);
        }
    }
}

#[test]
fn arm64_page_addresses_follow_physical_bodies() {
    if !tools() {
        return;
    }
    for introduce in [false, true] {
        exercise("aarch64-pc-windows-msvc", "adrp x0,0\nret", introduce);
    }
}

#[test]
fn arm64_local_link_register_captures_follow_physical_bodies() {
    if !tools() {
        return;
    }
    for introduce in [false, true] {
        exercise(
            "aarch64-pc-windows-msvc",
            "mov x9,x30\nbl 1f\n1: sub x0,x30,#8\nmov x30,x9\nret",
            introduce,
        );
    }
}

fn exercise(target: &str, code: &str, introduce: bool) {
    let t = P::new();
    let arm = target.starts_with("aarch64");
    let prefix = if target.starts_with("i686") { "_" } else { "" };
    let caller = t.cc_flags(target, "entry.s", &format!(".text\n.globl {prefix}entry\n{prefix}entry: ret\n.globl {prefix}anchor\n{prefix}anchor: ret\n"), &[]);
    let link = |fresh| {
        let out = Command::new(bald_executable())
            .args([
                "--no-fork",
                "--threads=1",
                "--stats",
                "/incremental",
                "/entry:entry",
                "/subsystem:console",
                "/nodefaultlib",
                "/safeseh:no",
                "/export:helper",
            ])
            .arg(format!(
                "/out:{}",
                t.path(if fresh { "fresh.exe" } else { "app.exe" })
                    .display()
            ))
            .args([caller.clone(), t.path("helper.obj")])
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
        assert_ok(&out);
        out
    };
    for (step, size) in [32, 384, 384, 768, 32].into_iter().enumerate() {
        let capture = !introduce || step >= 2;
        // A relocated CALL with a zero placeholder followed by POP is not
        // a local PC capture. Ordinary growth must still allow entry jumps.
        let ordinary = if arm {
            "mov w0,#42\nret"
        } else if prefix.is_empty() {
            "call anchor\npopq %rax\npushq %rax\nmov $42,%eax\nretq"
        } else {
            "call _anchor\npopl %eax\npushl %eax\nmov $42,%eax\nretl"
        };
        let body = if capture { code } else { ordinary };
        t.cc_flags(target, "helper.s", &format!(".text\n.globl {prefix}helper\n{prefix}helper:\n.Lself:\n{body}\n.space {size}-(.-{prefix}helper),0\n"), &[]);
        if capture && code.starts_with("call anchor") {
            // A no-op relocation does not turn CALL next into a real call.
            let path = t.path("helper.obj");
            let mut bytes = std::fs::read(&path).unwrap();
            let object = bald_coff::CoffObject::parse("helper", &bytes).unwrap();
            assert_eq!(object.relocs(0).len(), 1);
            let at = object.sections[0].pointer_to_relocations as usize;
            bytes[at + 8..at + 10].fill(0);
            std::fs::write(path, bytes).unwrap();
        }
        let out = link(false);
        let image = t.path("app.exe");
        let address = export_rva(&image, "helper");
        let first = read_at_rva(&image, address, 4);
        let thunk = if arm {
            u32::from_le_bytes(first.as_slice().try_into().unwrap()) & 0xfc00_0000 == 0x1400_0000
        } else {
            first[0] == 0xe9
        };
        if capture {
            // Each body computes its start from its own PC. An entry jump
            // would make its result differ from the exported function pointer.
            assert!(!thunk, "{target} step={step}: {}", stderr(&out));
            link(true);
            let fresh = t.path("fresh.exe");
            assert_eq!(read_at_rva(&fresh, export_rva(&fresh, "helper"), 4), first);
        } else if step == 1 {
            assert!(
                thunk && stderr(&out).contains("patch-link:"),
                "{}",
                stderr(&out)
            );
        }
        // Same-size edits and null links remain available after any fallback.
        assert!(stderr(&link(false)).contains("null-link:"));
    }
}
