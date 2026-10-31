#![cfg(not(windows))]
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok, run};
use bald_test_support_elf::elf_harness::{touch_future, write_file};
use std::path::Path;
use std::process::Command;

fn dump(path: &Path) -> String {
    let out = output_ok(
        Command::new("llvm-objdump")
            .args(["-d", "--no-show-raw-insn"])
            .arg(path),
        "llvm-objdump",
    );
    String::from_utf8(out.stdout).unwrap()
}

/// The instruction after the `_start` label.
fn first_start_instruction(disassembly: &str) -> &str {
    disassembly
        .split("<_start>:")
        .nth(1)
        .unwrap()
        .lines()
        .nth(1)
        .unwrap()
}

/// Run a Python check script over `image`.
fn python_check(script: &str, image: &Path) {
    output_ok(
        bald_test_support_base::python::command()
            .arg("-c")
            .arg(script)
            .arg(image),
        "python check",
    );
}

#[test]
fn branch_chains_preserve_addresses_and_collapse_without_a_depth_limit() {
    if !elf_x86_64_host() {
        return;
    }
    for aarch64 in [false, true] {
        let (jump, answer, start) = if aarch64 {
            (
                "b",
                "mov w0, #42\nret\n",
                "bl chain_0\nmov x8, #93\nsvc #0\n",
            )
        } else {
            (
                "jmp",
                "mov $42, %eax\nret\n",
                "call chain_0\nmov %eax, %edi\nmov $60, %eax\nsyscall\n",
            )
        };
        let mut t = TestDir::new();
        let mut source = String::new();
        for i in 0..64 {
            let next = if i == 63 {
                "answer".to_owned()
            } else {
                format!("chain_{}", i + 1)
            };
            source += &format!(
                ".section .text.chain_{i},\"ax\"\n.globl chain_{i}\n.hidden chain_{i}\nchain_{i}: {jump} {next}\n"
            );
        }
        source += ".section .text.answer,\"ax\"\n.globl answer\n.hidden answer\nanswer:\n";
        source += answer;
        source += ".section .text._start,\"ax\"\n.globl _start\n_start:\n";
        source += start;
        // A cyclic component must terminate in the optimizer, and an ordinary
        // function pointer must retain the original function's address.
        source +=
            &format!(".section .text.cycle_a,\"ax\"\n.globl cycle_a\ncycle_a:\n{jump} cycle_b\n");
        source +=
            &format!(".section .text.cycle_b,\"ax\"\n.globl cycle_b\ncycle_b:\n{jump} cycle_a\n");
        source += ".data\n.globl pointer\npointer: .quad chain_0\n";
        if aarch64 {
            let src = write_file(&t, "chain.s", &source);
            let obj = t.path("chain.o");
            output_ok(
                Command::new("clang")
                    .args(["--target=aarch64-linux-gnu", "-c"])
                    .arg(&src)
                    .arg("-o")
                    .arg(&obj),
                "clang",
            );
            t.objects.push(obj);
        } else {
            t.compile("chain.s", &source, &[]);
        }
        let plain = t.path("plain");
        t.link_ok(&["--no-branch-to-branch", "-o", plain.to_str().unwrap()]);
        // Chaining is off by default and, as in ld, -O2 leaves it off;
        // --branch-to-branch turns it on (ld.lld also turns it on from -O2).
        let default = t.path("default");
        t.link_ok(&["-o", default.to_str().unwrap()]);
        let code = |path: &Path| dump(path).split_once("Disassembly").unwrap().1.to_owned();
        assert_eq!(code(&default), code(&plain));
        let level = t.path("level");
        t.link_ok(&["-O2", "-o", level.to_str().unwrap()]);
        assert_eq!(code(&level), code(&plain));
        let optimized = t.link_ok(&["--branch-to-branch"]);
        let plain_dump = dump(&plain);
        let optimized_dump = dump(&optimized);
        assert!(
            first_start_instruction(&plain_dump).contains("<chain_0>"),
            "{plain_dump}"
        );
        assert!(
            first_start_instruction(&optimized_dump).contains("<answer>"),
            "{optimized_dump}"
        );
        for section in [".data", ".symtab"] {
            let read = |p: &Path| {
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
        python_check(
            r"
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
",
            &retained,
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
    touch_future(&obj);
    let exe = t.link_ok(&["--no-fork"]);
    assert_eq!(run(&exe).status.code(), Some(7));
}

#[test]
fn basic_block_fallthrough_deletes_jumps_and_inverts_conditions() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "blocks.s",
        r#"
.section .text.choose,"ax"
.globl choose
.type choose,@function
choose:
.cfi_startproc
test %edi,%edi
jne yes
jmp no
.cfi_endproc
.size choose, .-choose
.section .text.yes,"ax"
.globl yes
.type yes,@function
yes:
.cfi_startproc
mov $42,%eax
ret
.cfi_endproc
.size yes, .-yes
.section .text.no,"ax"
.globl no
.type no,@function
no:
.cfi_startproc
mov $7,%eax
jmp done
.cfi_endproc
.size no, .-no
.Lno_end:
.section .data.end,"aw"
.globl end_pointer
end_pointer: .quad .Lno_end
.section .text.done,"ax"
.globl done
done: ret
.section .text._start,"ax"
.globl _start
_start:
xor %edi,%edi
call choose
cmp $7,%eax
jne fail
mov $1,%edi
call choose
cmp $42,%eax
jne fail
xor %edi,%edi
jmp exit
fail: mov $1,%edi
exit: mov $60,%eax
syscall
"#,
        &[],
    );
    let plain = t.path("plain");
    t.link_ok(&["--no-branch-to-branch", "-o", plain.to_str().unwrap()]);
    let optimized = t.link_ok(&[
        "--no-branch-to-branch",
        "--optimize-bb-jumps",
        "--emit-relocs",
    ]);
    assert_eq!(run(&plain).status.code(), Some(0));
    assert_eq!(run(&optimized).status.code(), Some(0));
    let disassembly = dump(&optimized);
    let body = disassembly
        .split("<choose>:")
        .nth(1)
        .unwrap()
        .split("\n\n")
        .next()
        .unwrap();
    assert!(body.contains("je\t") && !body.contains("jmp"), "{body}");
    python_check(
        r"
import struct, sys
b = open(sys.argv[1], 'rb').read()
u64 = lambda p: struct.unpack_from('<Q', b, p)[0]
u32 = lambda p: struct.unpack_from('<I', b, p)[0]
shoff, shnum = u64(40), struct.unpack_from('<H', b, 60)[0]
s = [struct.unpack_from('<IIQQQQIIQQ', b, shoff + i*64) for i in range(shnum)]
st = next(x for x in s if x[1] == 2)
strings = s[st[6]]
names = b[strings[4]:strings[4]+strings[5]]
syms = {}
for p in range(st[4], st[4]+st[5], 24):
    name = names[u32(p):].split(b'\0')[0]
    syms[name] = (u64(p+8), u64(p+16))
assert syms[b'choose'][1] == 8, syms[b'choose']
assert syms[b'no'][1] == 5, syms[b'no']
ptr = syms[b'end_pointer'][0]
data = next(x for x in s if x[3] <= ptr < x[3]+x[5] and x[2] & 2)
assert u64(data[4]+ptr-data[3]) == syms[b'no'][0]+5
shstr = s[struct.unpack_from('<H', b, 62)[0]]
section_names = b[shstr[4]:shstr[4]+shstr[5]]
eh = next(x for x in s if section_names[x[0]:].split(b'\0')[0] == b'.eh_frame')
p = eh[4]
found = {}
while p < eh[4]+eh[5]:
    length = u32(p)
    if not length: break
    if u32(p+4):
        start = eh[3]+p+8-eh[4]+struct.unpack_from('<i', b, p+8)[0]
        found[start] = u32(p+12)
    p += 4+length
assert found[syms[b'choose'][0]] == 8, found
assert found[syms[b'no'][0]] == 5, found

for r in s:
    if r[1] != 4: continue
    target, symbols = s[r[7]], s[r[6]]
    for p in range(r[4], r[4]+r[5], 24):
        place, info, addend = struct.unpack_from('<QQq', b, p)
        if info & 0xffffffff not in (2,4): continue
        expected = u64(symbols[4]+(info>>32)*24+8) + addend - place
        actual = u32(target[4]+place-target[3])
        assert actual == expected & 0xffffffff, (hex(place),hex(actual),hex(expected))
",
        &optimized,
    );
    output_ok(
        Command::new("llvm-readelf").arg("--unwind").arg(&optimized),
        "llvm-readelf --unwind",
    );
}

#[test]
fn compiler_basic_blocks_preserve_exception_unwinding() {
    if !elf_x86_64_host() {
        return;
    }
    let t = TestDir::new();
    let source = write_file(
        &t,
        "exceptions.cpp",
        r"
volatile int input;
__attribute__((noinline)) int choose(int x) {
    if (x == 7) throw 42;
    if (x > 3) return x * 5;
    return x + 2;
}
int main() {
    for (int i=0; i<10; ++i) {
        input = i;
        try { int r = choose(input); if (r != (i > 3 ? i*5 : i+2)) return 1; }
        catch (int x) { if (i != 7 || x != 42) return 2; }
    }
}
",
    );
    let exe = t.path("exceptions");
    let linker = t.path("ld.lld");
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_bald"), &linker).unwrap();
    for _ in 0..3 {
        output_ok(
            Command::new("clang++")
                .args(["-O2", "-g", "-fbasic-block-sections=all"])
                .arg(format!("--ld-path={}", linker.display()))
                .arg("-Wl,--optimize-bb-jumps,--no-fork")
                .arg(&source)
                .arg("-o")
                .arg(&exe),
            "clang++",
        );
        assert_eq!(run(&exe).status.code(), Some(0));
    }
}

#[test]
fn empty_folded_jump_blocks_keep_aliases_and_converge() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "folded.s",
        r#"
.section .text.a,"ax"
.globl a
.type a,@function
a: jmp finish
.size a,.-a
.section .text.b,"ax"
.globl b
.type b,@function
b: jmp finish
.size b,.-b
.section .text.finish,"ax"
.globl finish
finish: mov $42,%edi
mov $60,%eax
syscall
.section .text._start,"ax"
.globl _start
_start: call a
"#,
        &[],
    );
    let out = t.link_ok(&["--icf=all", "--optimize-bb-jumps", "--emit-relocs"]);
    assert_eq!(run(&out).status.code(), Some(42));
    let nm = Command::new("nm").args(["-S"]).arg(&out).output().unwrap();
    let text = String::from_utf8(nm.stdout).unwrap();
    let address = |name: &str| {
        text.lines()
            .find(|l| l.split_whitespace().last() == Some(name))
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
    };
    assert_eq!(address("a"), address("b"));
    assert_eq!(address("a"), address("finish"));
}

#[test]
fn basic_blocks_do_not_fall_through_script_data() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "gap.s",
        r#"
.section .text.start,"ax"
.globl _start
_start: mov $42,%edi
jmp done
.section .text.done,"ax"
.globl done
done: mov $60,%eax
syscall
"#,
        &[],
    );
    let script = write_file(
        &t,
        "gap.ld",
        "SECTIONS { . = 0x400000; .text : { *(.text.start) BYTE(0xcc) *(.text.done) } }",
    );
    let out = t.link_ok(&["--optimize-bb-jumps", "-T", script.to_str().unwrap()]);
    assert_eq!(run(&out).status.code(), Some(42));
}

#[test]
fn branch_chains_across_files_are_identical_at_one_and_many_workers() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    for index in 0..32 {
        let target = if index == 31 {
            "answer".to_owned()
        } else {
            format!("step_{}", index + 1)
        };
        t.compile(
            &format!("step_{index}.s"),
            &format!(
                r#"
.section .text.step_{index},"ax"
.globl step_{index}
.hidden step_{index}
step_{index}: jmp {target}
"#
            ),
            &[],
        );
    }
    t.compile(
        "entry.s",
        r#"
.section .text.answer,"ax"
.globl answer
.hidden answer
answer: mov $42, %eax
ret
.section .text.start,"ax"
.globl _start
_start: call step_0
mov %eax, %edi
mov $60, %eax
syscall
"#,
        &[],
    );
    let serial = t.link_ok(&["--branch-to-branch", "--threads=1", "--build-id"]);
    let serial_bytes = std::fs::read(serial).unwrap();
    let parallel = t.link_ok(&["--branch-to-branch", "--threads=16", "--build-id"]);
    assert_eq!(std::fs::read(&parallel).unwrap(), serial_bytes);
    assert_eq!(run(&parallel).status.code(), Some(42));
    let disassembly = dump(&parallel);
    assert!(
        first_start_instruction(&disassembly).contains("<answer>"),
        "{disassembly}"
    );
}

#[test]
fn branch_chains_use_the_complete_plt32_destination() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "entries.s",
        r#"
.section .text.start,"ax"
.globl _start
_start: xor %eax,%eax
call trampoline@PLT+5
cmp $42,%eax
jne fail
call alternate@PLT-11
cmp $7,%eax
jne fail
xor %edi,%edi
jmp exit
fail: mov $1,%edi
exit: mov $60,%eax
syscall
.section .text.trampoline,"ax"
.globl trampoline,alternate
.hidden trampoline,alternate
trampoline: jmp answer
mov $42,%eax
ret
alternate: ret
.section .text.answer,"ax"
.globl answer
.hidden answer
answer: mov $7,%eax
ret
"#,
        &[],
    );
    for mode in ["--no-branch-to-branch", "--branch-to-branch"] {
        let image = t.link_ok(&[mode, "--emit-relocs", "--no-fork"]);
        assert_eq!(run(&image).status.code(), Some(0), "{mode}");
        python_check(
            r"
import struct, sys
b = open(sys.argv[1], 'rb').read()
shoff = struct.unpack_from('<Q', b, 40)[0]
shnum = struct.unpack_from('<H', b, 60)[0]
s = [struct.unpack_from('<IIQQQQIIQQ', b, shoff+i*64) for i in range(shnum)]
checked = 0
for r in s:
    if r[1] != 4: continue
    target, symbols = s[r[7]], s[r[6]]
    for p in range(r[4], r[4]+r[5], 24):
        place, info, addend = struct.unpack_from('<QQq', b, p)
        if info & 0xffffffff != 4: continue
        value = struct.unpack_from('<Q', b, symbols[4]+(info>>32)*24+8)[0]
        actual = struct.unpack_from('<I', b, target[4]+place-target[3])[0]
        assert actual == (value+addend-place) & 0xffffffff
        checked += 1
assert checked >= 3, checked
",
            &image,
        );
    }
}
