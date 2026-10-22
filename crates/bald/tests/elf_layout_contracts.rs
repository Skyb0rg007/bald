#![cfg(not(windows))]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok, run};
use bald_test_support_base::elf_tools::{available, clang_object, readelf_stdout};
use std::process::Command;

fn check_combined_sections(first: &str, second: &str, executable: bool) {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let entry_size = if first.contains('M') { ",1" } else { "" };
    t.compile(
        "first.s",
        &format!(".section .pool,\"{first}\",@progbits{entry_size}\n.byte 90,0\n"),
        &[],
    );
    t.compile(
        "second.s",
        &format!(
            ".section .pool,\"{second}\",@progbits{entry_size}\n.globl value\nvalue:\n{}\n",
            if executable {
                ".byte 0x31,0xc0,0xc3,0"
            } else {
                ".byte 42,0"
            }
        ),
        &[],
    );
    let probe = if executable {
        "call value\nmov %eax,%edi"
    } else {
        "movzbl value(%rip),%edi\nsub $42,%edi"
    };
    t.compile(
        "start.s",
        &format!(".text\n.globl _start\n_start:\n{probe}\nmov $60,%eax\nsyscall\n"),
        &[],
    );
    for large in [false, true] {
        if large {
            if first.contains('M') {
                // Put the second contributor in the next metadata chunk.
                let first_object = t.objects[0].clone();
                t.objects
                    .splice(0..1, std::iter::repeat_n(first_object, 1024));
            } else {
                // Exercise classification/folding above the 8192-section threshold.
                let padding = (0..8192)
                    .map(|i| format!(".section .padding.{i},\"\",@progbits\n"))
                    .collect::<String>();
                t.compile("padding.s", &padding, &[]);
            }
        }
        let threads = if large { "--threads=4" } else { "--threads=1" };
        let exe = t.link_ok(&[threads]);
        assert_eq!(run(&exe).status.code(), Some(0), "{first} + {second}");
    }
}

#[test]
fn ordinary_sections_keep_allocation_permissions() {
    check_combined_sections("", "a", false);
}

#[test]
fn ordinary_sections_keep_execution_permissions() {
    check_combined_sections("a", "ax", true);
}

#[test]
fn merged_sections_keep_allocation_permissions() {
    check_combined_sections("MS", "aMS", false);
}

#[test]
fn merged_sections_keep_execution_permissions() {
    check_combined_sections("aMS", "axMS", true);
}

#[test]
fn version_indices_cannot_use_the_hidden_bit() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("start.s", ".text\n.globl _start\n_start: ret\n", &[]);
    let script = t.path("versions.map");
    // Indices 0 and 1 are reserved. 32766 named versions fit; one more
    // would turn an ordinary index into VER_NDX_LOCAL | VERSYM_HIDDEN.
    let mut versions = (0..32766)
        .map(|n| format!("V{n} {{}};\n"))
        .collect::<String>();
    std::fs::write(&script, &versions).unwrap();
    let option = format!("--version-script={}", script.display());
    t.link_ok(&["-shared", &option]);
    let valid_len = versions.len();
    versions.push_str("OVERFLOW { global: _start; };\n");
    std::fs::write(&script, &versions).unwrap();
    let (_, out) = t.link(&["-shared", &option]);
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("15-bit"),
        "{out:?}"
    );
    // Definitions and imported versions share the same index space.
    versions.truncate(valid_len);
    std::fs::write(&script, &versions).unwrap();
    let provider = t.obj(
        "provider.s",
        ".data\n.globl imported\nimported: .quad 1\n",
        &[],
    );
    let provider_map = t.path("provider.map");
    std::fs::write(&provider_map, "IMPORT { global: imported; };\n").unwrap();
    let dso = t.path("provider.so");
    output_ok(
        Command::new("ld")
            .args(["-shared", "--version-script"])
            .arg(provider_map)
            .arg(provider)
            .arg("-o")
            .arg(&dso),
        "version provider",
    );
    t.compile("reference.s", ".data\n.quad imported\n", &[]);
    t.objects.push(dso);
    let (_, out) = t.link(&["-shared", &option]);
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("15-bit"),
        "{out:?}"
    );
}

#[test]
fn misaligned_ppc64_branch_is_an_error_instead_of_a_thunk_panic() {
    if !available("clang") {
        return;
    }
    let t = TestDir::new();
    let src = t.path("branch.s");
    let obj = clang_object(
        &src,
        ".text\n.globl _start\n_start: bl target\nnop\n.globl target\n.set target,0x7fffffff\n",
        &["--target=powerpc64le-linux-gnu"],
    );
    let out = Command::new(bald_executable())
        .arg("--no-fork")
        .arg(obj)
        .arg("-o")
        .arg(t.path("out"))
        .output()
        .unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("not 4-byte aligned"), "{err}");
    assert!(!err.contains("panicked"), "{err}");
}

#[test]
fn defsym_can_alias_an_import_with_a_copy_relocation() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let lib = t.obj(
        "lib.s",
        ".data\n.globl original\n.type original,@object\n.size original,4\noriginal: .long 42\n",
        &[],
    );
    let dso = t.path("libalias.so");
    output_ok(
        Command::new("ld")
            .arg("-shared")
            .arg(lib)
            .arg("-o")
            .arg(&dso),
        "shared input",
    );
    t.compile(
        "start.s",
        ".text\n.globl _start\n_start:\n\
        mov original(%rip),%eax\nmov alias(%rip),%edi\nsub %eax,%edi\n\
        mov $60,%eax\nsyscall\n",
        &[],
    );
    t.objects.push(dso);
    let exe = t.link_ok(&[
        "--dynamic-linker=/lib64/ld-linux-x86-64.so.2",
        "--defsym=alias=original",
        "--export-dynamic",
    ]);
    assert_eq!(run(&exe).status.code(), Some(0));
    let symbols = readelf_stdout(&["--dyn-syms", "-W"], &exe);
    assert!(
        symbols
            .lines()
            .any(|line| line.ends_with(" alias") && line.contains("OBJECT")),
        "{symbols}"
    );
}

#[test]
fn a_later_tls_contributor_still_gets_a_tls_template() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("plain.s", ".section .pool,\"aw\",@progbits\n.quad 7\n", &[]);
    t.compile(
        "tls.s",
        ".section .pool,\"awT\",@progbits\n\
        .globl value\n.type value,@tls_object\nvalue: .quad 42\n",
        &[],
    );
    let lib = t.link_ok(&["-shared"]);
    let client = t.obj(
        "client.c",
        "extern __thread long value; int main(void) { return value != 42; }",
        &[],
    );
    let exe = t.path("client");
    output_ok(
        Command::new("cc").arg(client).arg(lib).arg("-o").arg(&exe),
        "TLS client",
    );
    assert_eq!(run(&exe).status.code(), Some(0));
}

#[test]
fn defsym_import_aliases_need_a_copy_or_plt_address() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let lib = t.obj(
        "function.s",
        ".text\n.globl original\n.type original,@function\noriginal: mov $42,%eax\nret\n",
        &[],
    );
    let dso = t.path("function.so");
    output_ok(
        Command::new("ld")
            .arg("-shared")
            .arg(lib)
            .arg("-o")
            .arg(&dso),
        "function provider",
    );
    let source = |reference: &str| {
        format!(
            ".text\n.globl _start\n_start:\n{reference}\ncall alias\nsub $42,%eax\nmov %eax,%edi\nmov $60,%eax\nsyscall\n"
        )
    };
    for reference in ["call original", "mov $original,%rax"] {
        t.objects.clear();
        t.compile("start.s", &source(reference), &[]);
        t.objects.push(dso.clone());
        let exe = t.link_ok(&[
            "--dynamic-linker=/lib64/ld-linux-x86-64.so.2",
            "--defsym=alias=middle",
            "--defsym=middle=original",
        ]);
        assert_eq!(run(&exe).status.code(), Some(0));
    }
    t.objects.clear();
    t.compile("unmaterialized.s", &source(""), &[]);
    t.objects.push(dso);
    let (_, out) = t.link(&["--defsym=alias=original"]);
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("has no link-time address"),
        "{out:?}"
    );
}

#[test]
fn nobits_sizes_cannot_wrap_during_binning_or_address_assignment() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let obj = t.compile(
        "huge.s",
        ".text\n.globl _start\n_start: ret\n.bss\n.space 8\n",
        &[],
    );
    let original = std::fs::read(&obj).unwrap();
    let headers = u64::from_le_bytes(original[40..48].try_into().unwrap()) as usize;
    let count = u16::from_le_bytes(original[60..62].try_into().unwrap()) as usize;
    let bss = (1..count)
        .map(|i| headers + i * 64)
        .find(|&at| u32::from_le_bytes(original[at + 4..at + 8].try_into().unwrap()) == 8)
        .unwrap();
    // No huge file allocation is needed for SHT_NOBITS. Exercise both a
    // single address-range wrap and overflow while combining contributors.
    for copies in [1, 2] {
        let mut data = original.clone();
        data[bss + 32..bss + 40].copy_from_slice(&u64::MAX.to_le_bytes());
        std::fs::write(&obj, data).unwrap();
        t.objects = vec![obj.clone(); copies];
        let (_, out) = t.link(&[
            "-shared",
            "--no-check-sections",
            "--allow-multiple-definition",
        ]);
        assert!(!out.status.success());
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("overflows u64"), "{err}");
        assert!(!err.contains("panicked"), "{err}");
    }
}

#[test]
fn elf32_nobits_cannot_extend_past_the_address_space() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "huge32.s",
        ".text\n.globl _start\n_start: ret\n.bss\n.space 0xffffffff\n",
        &["-m32"],
    );
    let (_, out) = t.link(&["-m", "elf_i386", "--no-check-sections"]);
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("ELF32 address space"),
        "{out:?}"
    );
}

#[test]
fn script_alignment_past_the_address_space_wraps_like_gnu_ld() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("start.s", ".text\n.globl _start\n_start: ret\n", &[]);
    let script = t.path("wrap.ld");
    std::fs::write(
        &script,
        "SECTIONS { .text 0xffffffffffffffff : ALIGN(16) { *(.text) } }",
    )
    .unwrap();
    // GNU ld moves the start to 0 with a warning (lld rejects the script);
    // aligning past the top used to underflow the padding in debug builds.
    let script = script.to_str().unwrap();
    let exe = t.link_ok(&["-T", script]);
    let sections = readelf_stdout(&["-SW"], &exe);
    let text = sections
        .lines()
        .find(|line| line.contains(" .text "))
        .unwrap();
    assert!(text.contains(" 0000000000000000 "), "{sections}");
}

#[test]
fn common_alignment_that_is_not_a_power_of_two_rounds_up_like_gnu_ld() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.compile(
        "commons.s",
        ".text\n.globl _start\n_start: ret\n.comm one,1,1\n.comm odd,8,4\n",
        &[],
    );
    // Rewrite `odd`'s alignment (a COMMON symbol's st_value) to 3, which
    // assemblers refuse to write.
    let mut bytes = std::fs::read(&object).unwrap();
    let word = |b: &[u8], at: usize, n: usize| {
        (0..n).fold(0u64, |v, i| v | u64::from(b[at + i]) << (8 * i)) as usize
    };
    let (shoff, shnum) = (word(&bytes, 0x28, 8), word(&bytes, 0x3c, 2));
    let symtab = (0..shnum)
        .map(|i| shoff + i * 64)
        .find(|&sh| word(&bytes, sh + 4, 4) == 2)
        .unwrap();
    let (offset, size) = (word(&bytes, symtab + 24, 8), word(&bytes, symtab + 32, 8));
    let odd = (offset..offset + size)
        .step_by(24)
        .find(|&sym| word(&bytes, sym + 6, 2) == 0xfff2 && word(&bytes, sym + 8, 8) == 4)
        .unwrap();
    bytes[odd + 8] = 3;
    std::fs::write(&object, bytes).unwrap();
    // GNU ld rounds the alignment up to 4 (lld rejects it).
    let exe = t.link_ok(&[]);
    let symbols = readelf_stdout(&["-sW"], &exe);
    let address = symbols
        .lines()
        .find(|line| line.ends_with(" odd"))
        .and_then(|line| line.split_whitespace().nth(1))
        .map(|value| u64::from_str_radix(value, 16).unwrap())
        .unwrap();
    assert_eq!(address % 4, 0, "{symbols}");
    let sections = readelf_stdout(&["-SW"], &exe);
    let bss = sections
        .lines()
        .find(|line| line.contains(" .bss "))
        .unwrap();
    assert!(bss.trim_end().ends_with(" 4"), "{sections}");
}
