use std::path::Path;
use std::process::Output;

use crate::elf_tools::readelf_stdout;

pub use bald_test_support_verdict::Verdict;

pub fn relink_verdict(out: &Output) -> Verdict {
    let err = String::from_utf8_lossy(&out.stderr);
    if err.contains("patch-link") {
        Verdict::Patch
    } else if err.contains("null-link") {
        Verdict::Null
    } else {
        Verdict::Full
    }
}

/// Assert that a relink succeeded with the `want` verdict.
#[track_caller]
pub fn assert_verdict(out: &Output, want: Verdict) {
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{err}");
    assert_eq!(relink_verdict(out), want, "{err}");
}

pub const FAST_A_ASM: &str = r"
.globl value
value:
    lea msg(%rip), %rsi     # a relocation, so the patch restores a window
    .fill 24, 1, 0x90       # keep the editable imm OUTSIDE the reloc's
                            # +-16-byte window, or the (correct) fallback
                            # to a full link kicks in
    movl $0x2a, %eax        # imm32: edits here never change section sizes
    ret
.data
msg: .byte 1
";

pub const FAST_START_ASM: &str = r"
.globl _start
_start:
    call value
    mov %eax, %edi
    mov $60, %eax
    syscall
";

pub const DRIFT_F_BASE: &str = "int value(int x) { int a = x + 7; a *= 3; a ^= 12; return a + 10; }\n";

pub const DRIFT_F_EDIT: &str = "int value(int x) { int a = x + 7; a *= 3; a ^= 12; a += x; return a + 10; }\n";

pub const DRIFT_MAIN: &str = "int value(int x);\nvoid _start(void) {\n    int r = value(5);\n    __asm__ volatile(\"mov $60, %%eax; mov %0, %%edi; syscall\" :: \"r\"(r) : \"eax\", \"edi\");\n}\n";

/// Shared gc fodder: a live function, a dead function, and a dead blob big
/// enough that collection visibly shrinks the output.
pub const GC_FODDER: &str = "
int used(int x) { return x + 1; }
int unused_fn(int x) {
    volatile int big[512];
    for (int i = 0; i < 512; i++) big[i] = x * i;
    return big[7];
}
const char unused_blob[4096] = { 1 };";

/// Addresses of the named symbols in the output, via readelf.
pub fn sym_addrs(exe: &Path, names: &[&str]) -> Vec<u64> {
    sym_addrs_opt(exe, names)
        .into_iter()
        .zip(names)
        .map(|(addr, n)| addr.unwrap_or_else(|| panic!("symbol {n} missing")))
        .collect()
}

/// Addresses of the named symbols in the output, `None` for absent names
/// (e.g. symbols of an ICF-folded section, which `.symtab` omits).
pub fn sym_addrs_opt(exe: &Path, names: &[&str]) -> Vec<Option<u64>> {
    let text = readelf_stdout(&["-sW"], exe);
    names
        .iter()
        .map(|n| {
            text.lines()
                .find(|l| l.split_whitespace().last() == Some(*n))
                .map(|l| u64::from_str_radix(l.split_whitespace().nth(1).unwrap(), 16).unwrap())
        })
        .collect()
}
