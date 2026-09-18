#![cfg(not(windows))]
use bald_test_support::elf_core::*;
use std::process::Command;

fn dump(path: &std::path::Path) -> String {
    let out = Command::new("llvm-objdump")
        .args(["-d", "--no-show-raw-insn"])
        .arg(path)
        .output()
        .expect("llvm-objdump");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn branch_chains_preserve_addresses_and_collapse_without_a_depth_limit() {
    if !elf_x86_64_host() {
        return;
    }
    for aarch64 in [false, true] {
        let mut t = TestDir::new();
        let mut source = String::new();
        for i in 0..64 {
            let next = if i == 63 {
                "answer".to_owned()
            } else {
                format!("chain_{}", i + 1)
            };
            source += &format!(
                ".section .text.chain_{i},\"ax\"\n.globl chain_{i}\n.hidden chain_{i}\nchain_{i}: {} {next}\n",
                if aarch64 { "b" } else { "jmp" }
            );
        }
        source += ".section .text.answer,\"ax\"\n.globl answer\n.hidden answer\nanswer:\n";
        source += if aarch64 {
            "mov w0, #42\nret\n"
        } else {
            "mov $42, %eax\nret\n"
        };
        source += ".section .text._start,\"ax\"\n.globl _start\n_start:\n";
        source += if aarch64 {
            "bl chain_0\nmov x8, #93\nsvc #0\n"
        } else {
            "call chain_0\nmov %eax, %edi\nmov $60, %eax\nsyscall\n"
        };
        // A cyclic component must terminate in the optimizer, and an ordinary
        // function pointer must retain the original function's address.
        source += ".section .text.cycle_a,\"ax\"\n.globl cycle_a\ncycle_a:\n";
        source += if aarch64 {
            "b cycle_b\n"
        } else {
            "jmp cycle_b\n"
        };
        source += ".section .text.cycle_b,\"ax\"\n.globl cycle_b\ncycle_b:\n";
        source += if aarch64 {
            "b cycle_a\n"
        } else {
            "jmp cycle_a\n"
        };
        source += ".data\n.globl pointer\npointer: .quad chain_0\n";
        if aarch64 {
            let src = t.path("chain.s");
            let obj = t.path("chain.o");
            std::fs::write(&src, &source).unwrap();
            let out = Command::new("clang")
                .args(["--target=aarch64-linux-gnu", "-c"])
                .arg(&src)
                .arg("-o")
                .arg(&obj)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            t.objects.push(obj);
        } else {
            t.compile("chain.s", &source, &[]);
        }
        let plain = t.path("plain");
        t.link_ok(&["--no-branch-to-branch", "-o", plain.to_str().unwrap()]);
        let optimized = t.link_ok(&[]);
        let plain_dump = dump(&plain);
        let optimized_dump = dump(&optimized);
        let entry = |s: &str| {
            s.split("<_start>:")
                .nth(1)
                .unwrap()
                .lines()
                .nth(1)
                .unwrap()
                .to_owned()
        };
        assert!(entry(&plain_dump).contains("<chain_0>"), "{plain_dump}");
        assert!(
            entry(&optimized_dump).contains("<answer>"),
            "{optimized_dump}"
        );
        for section in [".data", ".symtab"] {
            let read = |p: &std::path::Path| {
                Command::new("llvm-readelf")
                    .arg(format!("--hex-dump={section}"))
                    .arg(p)
                    .output()
                    .unwrap()
                    .stdout
            };
            assert_eq!(
                read(&plain),
                read(&optimized),
                "addresses changed: {section}"
            );
        }
        let retained = t.link_ok(&["--emit-relocs"]);
        let check = Command::new("python3")
            .arg("-c")
            .arg(
                r#"
import struct, sys
b = open(sys.argv[1], 'rb').read()
u64 = lambda p: struct.unpack_from('<Q', b, p)[0]
u32 = lambda p: struct.unpack_from('<I', b, p)[0]
shoff, shnum = u64(40), struct.unpack_from('<H', b, 60)[0]
sections = [struct.unpack_from('<IIQQQQIIQQ', b, shoff + i*64) for i in range(shnum)]
checked = 0
for relsec in sections:
    if relsec[1] != 4: continue
    symsec, targetsec = sections[relsec[6]], sections[relsec[7]]
    for p in range(relsec[4], relsec[4]+relsec[5], 24):
        place, info, addend = struct.unpack_from('<QQq', b, p)
        kind = info & 0xffffffff
        if kind not in (4, 282, 283): continue
        value = u64(symsec[4] + (info >> 32)*24 + 8)
        word = u32(targetsec[4] + place - targetsec[3])
        expected = value + addend - place
        actual = word if kind == 4 else (word & 0x3ffffff) << 2
        mask = 0xffffffff if kind == 4 else 0xfffffff
        assert actual & mask == expected & mask, (hex(place), hex(actual), hex(expected))
        checked += 1
assert checked >= 65, checked
"#,
            )
            .arg(&retained)
            .output()
            .unwrap();
        assert!(
            check.status.success(),
            "{}",
            String::from_utf8_lossy(&check.stderr)
        );
        if aarch64 {
            assert_eq!(
                Command::new("qemu-aarch64-static")
                    .arg(&optimized)
                    .status()
                    .unwrap()
                    .code(),
                Some(42)
            );
        } else {
            assert_eq!(run(&optimized).status.code(), Some(42));
        }
    }
}

#[test]
fn shared_branch_chains_keep_interposable_calls_on_the_plt() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "shared.s",
        r#"
.section .text.call,"ax"
.globl caller
caller: call trampoline@PLT
ret
.section .text.tramp,"ax"
.globl trampoline
trampoline: jmp answer@PLT
.section .text.answer,"ax"
.globl answer
answer: mov $42, %eax
ret
"#,
        &[],
    );
    let plain = t.path("plain.so");
    t.link_ok(&[
        "-shared",
        "--no-branch-to-branch",
        "-o",
        plain.to_str().unwrap(),
    ]);
    let optimized = t.link_ok(&["-shared"]);
    assert_eq!(
        dump(&plain),
        dump(&optimized).replace(optimized.to_str().unwrap(), plain.to_str().unwrap())
    );
}

#[test]
fn changing_a_trampoline_opcode_invalidates_warm_rewrites() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let obj = t.compile(
        "trampoline.s",
        r#"
.section .text._start,"ax"
.globl _start
_start: mov $7, %eax
call trampoline
mov %eax, %edi
mov $60, %eax
syscall
.section .text.trampoline,"ax"
.globl trampoline
trampoline: jmp answer
.section .text.answer,"ax"
.globl answer
answer: mov $42, %eax
ret
"#,
        &[],
    );
    let exe = t.link_ok(&["--no-fork"]);
    assert_eq!(run(&exe).status.code(), Some(42));
    let mut bytes = std::fs::read(&obj).unwrap();
    // Preserve the relocation table and every offset, changing only the
    // instruction: return immediately instead of jumping to answer.
    let opcode = bytes
        .windows(5)
        .position(|b| b == [0xe9, 0, 0, 0, 0])
        .unwrap();
    bytes[opcode] = 0xc3;
    std::fs::write(&obj, bytes).unwrap();
    std::fs::File::open(&obj)
        .unwrap()
        .set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(2))
        .unwrap();
    let exe = t.link_ok(&["--no-fork"]);
    assert_eq!(run(&exe).status.code(), Some(7));
}
