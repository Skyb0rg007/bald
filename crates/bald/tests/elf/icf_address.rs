//! ICF and observable addresses: which sections may share an address
//! (address-significance across files, exports, data) and which unwind
//! differences keep identical code apart.

use bald_test_support_base::elf_core::{TestDir, output_ok, run};
use bald_test_support_base::elf_tools::readelf_stdout;
use bald_test_support_dynamic::driver::with_bald;
use bald_test_support_elf::elf_harness::{write_file, x86_64_host};
use std::path::PathBuf;
use std::process::Command;

/// `_start` and `exit` without a C library.
const START: &str = "void exit(int c){ __asm__ volatile(\"syscall\"::\"a\"(60),\"D\"(c)); __builtin_unreachable(); }\n";

/// Compares the addresses of `int f1(void)` and `int f2(void)`. Exit code:
/// 1 if they share one.
const VOID_PAIR_USER: &str = "void exit(int c){ __asm__ volatile(\"syscall\"::\"a\"(60),\"D\"(c)); __builtin_unreachable(); }
int f1(void), f2(void);
int (*volatile p1)(void) = f1, (*volatile p2)(void) = f2;
void _start(void){ exit(p1 == p2); }
";

fn have(tool: &str) -> bool {
    let present = Command::new(tool).arg("--version").output().is_ok();
    if !present {
        eprintln!("skipping: {tool} not available");
    }
    present
}

fn clang(t: &TestDir, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let src = write_file(t, &format!("{name}.c"), source);
    let obj = t.path(&format!("{name}.o"));
    output_ok(
        Command::new("clang")
            .args(["-c", "-O1", "-fno-pic"])
            .args(flags)
            .arg("-o")
            .arg(&obj)
            .arg(&src),
        "clang",
    );
    obj
}

fn link(t: &TestDir, name: &str, args: &[&str], objects: &[&PathBuf]) -> PathBuf {
    let out = t.path(name);
    output_ok(
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .arg("--no-fork")
            .args(args)
            .arg("-o")
            .arg(&out)
            .args(objects),
        "bald",
    );
    out
}

/// Identical functions in one object; a second object compares their
/// addresses. Exit code: 1 if they share one.
fn address_compare_pair(t: &TestDir, referrer_flags: &[&str]) -> (PathBuf, PathBuf) {
    let defs = clang(
        t,
        "defs",
        "int f1(int x) { return x * 5 + 2; }\nint f2(int x) { return x * 5 + 2; }\n",
        &["-ffunction-sections", "-faddrsig"],
    );
    let user = clang(
        t,
        "user",
        &format!(
            "{START}int f1(int), f2(int);\nint (*volatile p1)(int) = f1, (*volatile p2)(int) = f2;\nvoid _start(void){{ exit(p1 == p2); }}\n"
        ),
        referrer_flags,
    );
    (defs, user)
}

#[test]
fn safe_icf_keeps_functions_whose_address_another_file_takes() {
    if !x86_64_host() || !have("clang") {
        return;
    }
    // The defining file's own table does not list f1 or f2; the referrer's
    // does (undefined symbols included), and a referrer without a table
    // must be assumed to compare them. lld keeps them apart either way.
    for flags in [&["-faddrsig"][..], &["-fno-addrsig"][..]] {
        let t = TestDir::new();
        let (defs, user) = address_compare_pair(&t, flags);
        let exe = link(&t, "out", &["--icf=safe"], &[&defs, &user]);
        assert_eq!(run(&exe).status.code(), Some(0), "{flags:?}");
    }
}

#[test]
fn safe_icf_keeps_exported_functions_apart() {
    if !x86_64_host() || !have("clang") {
        return;
    }
    // Another module may compare an exported function's address.
    let t = TestDir::new();
    let defs = clang(
        &t,
        "defs",
        "int f1(int x) { return x * 5 + 2; }\nint f2(int x) { return x * 5 + 2; }\n",
        &["-ffunction-sections", "-faddrsig", "-fPIC"],
    );
    let lib = link(&t, "lib.so", &["-shared", "--icf=safe"], &[&defs]);
    let symbols = readelf_stdout(&["--dyn-syms", "-W"], &lib);
    let address = |name: &str| {
        symbols
            .lines()
            .find(|line| line.split_whitespace().last() == Some(name))
            .and_then(|line| line.split_whitespace().nth(1))
            .unwrap_or_else(|| panic!("{name} missing:\n{symbols}"))
            .to_string()
    };
    assert_ne!(address("f1"), address("f2"), "{symbols}");
}

#[test]
fn all_icf_keeps_data_whose_address_is_compared() {
    if !x86_64_host() || !have("clang") {
        return;
    }
    // --icf=all may fold functions whose address is taken, but not
    // constants, unless --ignore-data-address-equality says so.
    let t = TestDir::new();
    let data = clang(
        &t,
        "data",
        "const int x[4] = {1, 2, 3, 4};\nconst int y[4] = {1, 2, 3, 4};\n",
        &["-fdata-sections", "-faddrsig"],
    );
    let user = clang(
        &t,
        "user",
        &format!(
            "{START}extern const int x[4], y[4];\nconst int *volatile px = x, *volatile py = y;\nvoid _start(void){{ exit(px == py); }}\n"
        ),
        &["-faddrsig"],
    );
    let kept = link(&t, "kept", &["--icf=all"], &[&data, &user]);
    assert_eq!(run(&kept).status.code(), Some(0));
    let folded = link(
        &t,
        "folded",
        &["--icf=all", "--ignore-data-address-equality"],
        &[&data, &user],
    );
    assert_eq!(run(&folded).status.code(), Some(1));
}

#[test]
fn icf_compares_unwind_rules_of_llvm_assembled_objects() {
    if !x86_64_host() || !have("clang") {
        return;
    }
    // LLVM types .eh_frame SHT_X86_64_UNWIND; its FDEs still join the fold
    // identity, so identical code with different unwind rules stays apart.
    let t = TestDir::new();
    let defs = clang(
        &t,
        "defs",
        "int f1(void) { return 5; }\nint f2(void) { __asm__ volatile(\".cfi_undefined %rip\"); return 5; }\n",
        &["-ffunction-sections"],
    );
    assert!(readelf_stdout(&["-SW"], &defs).contains("X86_64_UNWIND"));
    let user = clang(&t, "user", VOID_PAIR_USER, &[]);
    let exe = link(&t, "out", &["--icf=all"], &[&defs, &user]);
    assert_eq!(run(&exe).status.code(), Some(0));
}

#[test]
fn icf_ignores_trailing_cfa_nops_in_fdes() {
    if !x86_64_host() || !have("clang") {
        return;
    }
    // f2's FDE equals f1's but for four more DW_CFA_nops, as an assembler
    // pads a section's last FDE (Mold's arch-x86_64-icf-fde-padding test).
    // GNU as keeps .eh_frame SHT_PROGBITS, LLVM's assembler types it
    // SHT_X86_64_UNWIND: both must fold.
    let asm = ".section .text.f1,\"ax\",@progbits
.globl f1
f1:
  mov $5, %eax
  ret
.section .text.f2,\"ax\",@progbits
.globl f2
f2:
  mov $5, %eax
  ret
.section .eh_frame,\"a\",@progbits
cie: .long 16, 0; .byte 1; .asciz \"zR\"; .byte 1, 0x78, 16, 1, 0x1b, 0, 0, 0
.long 16, . - cie, f1 - ., 6, 0
.long 20, . - cie, f2 - ., 6, 0, 0
";
    let t = TestDir::new();
    let src = write_file(&t, "pad.s", asm);
    let user = clang(&t, "user", VOID_PAIR_USER, &[]);
    let mut assemblers = vec![("clang", vec!["-c"])];
    if have("as") {
        assemblers.push(("as", vec![]));
    }
    for (assembler, flags) in assemblers {
        let obj = t.path(&format!("pad-{assembler}.o"));
        output_ok(
            Command::new(assembler)
                .args(&flags)
                .arg("-o")
                .arg(&obj)
                .arg(&src),
            assembler,
        );
        let exe = link(
            &t,
            &format!("out-{assembler}"),
            &["--icf=all"],
            &[&obj, &user],
        );
        assert_eq!(run(&exe).status.code(), Some(1), "{assembler}");
    }
}

/// Assemble `asm` with clang and link it under `--icf=all` with a caller
/// comparing the addresses of `f1` and `f2`; the exit code is 1 if they
/// share one.
fn fold_pair(t: &TestDir, name: &str, asm: &str) -> Option<i32> {
    let src = write_file(t, &format!("{name}.s"), asm);
    let obj = t.path(&format!("{name}.o"));
    output_ok(
        Command::new("clang")
            .arg("-c")
            .arg("-o")
            .arg(&obj)
            .arg(&src),
        "clang",
    );
    let user = clang(t, &format!("{name}-user"), VOID_PAIR_USER, &[]);
    let exe = link(t, &format!("{name}.out"), &["--icf=all"], &[&obj, &user]);
    run(&exe).status.code()
}

/// `f1` and `f2`, identical code in the `text` sections, with FDEs naming
/// `personality` and `lsda`; `tables` defines the LSDAs.
fn eh_pair(personality: [&str; 2], lsda: [&str; 2], text: [&str; 2], tables: &str) -> String {
    let mut asm = String::new();
    for i in 0..2 {
        asm += &format!(
            ".section {text},\"ax\",@progbits
.globl f{n}
f{n}:
  .cfi_startproc
  .cfi_personality 0x3, {personality}
  .cfi_lsda 0x3, {lsda}
  movl $7, %eax
  ret
  .cfi_endproc
",
            text = text[i],
            n = i + 1,
            personality = personality[i],
            lsda = lsda[i],
        );
    }
    asm + ".section .text.pers,\"ax\",@progbits
.globl pers1, pers2
pers1: ret
pers2: nop
  ret
" + tables
}

#[test]
fn icf_compares_what_unwind_records_point_at() {
    if !x86_64_host() || !have("clang") {
        return;
    }
    // FDEs equal byte for byte, but for the LSDA or personality they name:
    // lld and Mold keep such functions apart, as must every linker that
    // would otherwise run one function's catch clauses for the other.
    let t = TestDir::new();
    let shared = ".section .rodata.lsda,\"a\",@progbits
lsda: .quad 1
lsda8: .quad 2
";
    let text = [".text.f1", ".text.f2"];
    let offset = eh_pair(["pers1"; 2], ["lsda", "lsda8"], text, shared);
    assert_eq!(fold_pair(&t, "offset", &offset), Some(0));
    let personality = eh_pair(["pers1", "pers2"], ["lsda"; 2], text, shared);
    assert_eq!(fold_pair(&t, "personality", &personality), Some(0));
    let same = eh_pair(["pers1"; 2], ["lsda"; 2], text, shared);
    assert_eq!(fold_pair(&t, "same", &same), Some(1));
    // GCC's cold part `.text.unlikely.<name>` points into the hot part's
    // `.gcc_except_table.<name>`: equal tables fold, unequal ones do not.
    let cold = |second: u64| {
        eh_pair(
            ["pers1"; 2],
            ["lsda1b", "lsda2b"],
            [".text.unlikely.f1", ".text.unlikely.f2"],
            &format!(
                ".section .gcc_except_table.f1,\"a\",@progbits
.quad 1
lsda1b: .quad 2
.section .gcc_except_table.f2,\"a\",@progbits
.quad 1
lsda2b: .quad {second}
"
            ),
        )
    };
    assert_eq!(fold_pair(&t, "cold-equal", &cold(2)), Some(1));
    assert_eq!(fold_pair(&t, "cold-unequal", &cold(3)), Some(0));
}

#[test]
fn icf_pairs_fdes_by_their_position_in_the_function() {
    if !x86_64_host() || !have("clang") {
        return;
    }
    // Both sections hold two functions with the same two FDEs, but in f2's
    // the one adjusting the CFA covers the second function, not the first.
    let t = TestDir::new();
    let asm = ".section .text.f1,\"ax\",@progbits
.globl f1
f1: .cfi_startproc
  push %rbp
  .cfi_adjust_cfa_offset 8
  pop %rbp
  ret
  .cfi_endproc
f1b: .cfi_startproc
  push %rbp
  pop %rbp
  ret
  .cfi_endproc
.section .text.f2,\"ax\",@progbits
.subsection 1
f2b: .cfi_startproc
  push %rbp
  .cfi_adjust_cfa_offset 8
  pop %rbp
  ret
  .cfi_endproc
.subsection 0
.globl f2
f2: .cfi_startproc
  push %rbp
  pop %rbp
  ret
  .cfi_endproc
";
    assert_eq!(fold_pair(&t, "order", asm), Some(0));
}

#[test]
fn safe_icf_ignores_an_addrsig_table_relinked_by_ld_r() {
    if !x86_64_host() || !have("clang") || !have("ld") {
        return;
    }
    // GNU ld -r keeps .llvm_addrsig with sh_link 0 and its symbol indexes
    // stale; trusting it would fold f1 and f2, whose addresses are compared.
    let t = TestDir::new();
    let both = clang(
        &t,
        "both",
        &format!(
            "int f1(int x) {{ return x * 5 + 2; }}\nint f2(int x) {{ return x * 5 + 2; }}\n\
             int (*volatile p1)(int) = f1, (*volatile p2)(int) = f2;\n\
             {START}void _start(void){{ exit(p1 == p2); }}\n"
        ),
        &["-ffunction-sections", "-faddrsig"],
    );
    let relinked = t.path("relinked.o");
    output_ok(
        Command::new("ld")
            .arg("-r")
            .arg("-o")
            .arg(&relinked)
            .arg(&both),
        "ld -r",
    );
    if !readelf_stdout(&["-SW"], &relinked).contains("llvm_addrsig") {
        eprintln!("skipping: ld -r dropped .llvm_addrsig");
        return;
    }
    let out = t.path("out");
    let output = output_ok(
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(["--no-fork", "--icf=safe", "-o"])
            .arg(&out)
            .arg(&relinked),
        "bald",
    );
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("--icf=safe conservatively ignores SHT_LLVM_ADDRSIG"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(run(&out).status.code(), Some(0));
}

#[test]
fn icf_folds_relro_data_and_keeps_one_relative_relocation() {
    if !x86_64_host() || !have("clang") {
        return;
    }
    // A constant holding a pointer lives in `.data.rel.ro` in a PIE: lld
    // folds it like read-only data under either mode, and with it the
    // functions that differ only in which copy they name. The kept copy's
    // pointer still needs its RELATIVE relocation; the folded one's none.
    // (What rustc emits for a panic location: an unnamed_addr constant,
    // absent from the empty address-significance table.)
    let t = TestDir::new();
    let pie = [
        "-fPIE",
        "-ffunction-sections",
        "-fdata-sections",
        "-faddrsig",
    ];
    let unit = |n: u32| {
        format!(
            ".section .text.f{n},\"ax\",@progbits\n.globl f{n}\n.type f{n},@function\n\
             f{n}:\n  cmpl $5, %edi\n  jle 1f\n  leaq .LL{n}(%rip), %rdi\n  jmp report@PLT\n\
             1:\n  leal (%rdi,%rdi,2), %eax\n  ret\n\
             .section .data.rel.ro..LL{n},\"aw\",@progbits\n.p2align 3\n\
             .LL{n}:\n  .quad .Lstr\n  .long 10\n  .zero 4\n\
             .section .rodata.str1.1,\"aMS\",@progbits,1\n.Lstr:\n  .asciz \"a.rs\"\n\
             .addrsig\n"
        )
    };
    let a = clang(&t, "a", &unit(1), &["-x", "assembler"]);
    let b = clang(&t, "b", &unit(2), &["-x", "assembler"]);
    let main = clang(
        &t,
        "main",
        "struct loc { const char *file; int line; };\n\
         int report(const struct loc *l) { return l->line + l->file[0]; }\n\
         int f1(int), f2(int);\n\
         int main(void) { return f1(9) + f2(9) == 2 * (10 + 'a') ? 0 : 1; }\n",
        &pie,
    );
    let relative = |exe: &PathBuf| {
        readelf_stdout(&["-r", "-W"], exe)
            .matches("R_X86_64_RELATIVE")
            .count()
    };
    let link = |name: &str, flags: &[&str]| {
        let exe = t.path(name);
        let output = output_ok(
            with_bald("clang", &t)
                .arg("-pie")
                .args(flags)
                .arg("-o")
                .arg(&exe)
                .args([&main, &a, &b]),
            "clang",
        );
        let mut report = String::from_utf8_lossy(&output.stdout).into_owned();
        report.push_str(&String::from_utf8_lossy(&output.stderr));
        (exe, report)
    };
    let (unfolded, _) = link("unfolded", &[]);
    for mode in ["safe", "all"] {
        let flag = format!("-Wl,--icf={mode}");
        let (exe, report) = link(mode, &[&flag, "-Wl,--no-fork,--print-icf-sections"]);
        assert_eq!(run(&exe).status.code(), Some(0), "{mode}");
        // f2's symbol goes with its section, so the report says it folded.
        for section in ["(.text.f2)", "(.data.rel.ro..LL2)"] {
            assert!(
                report
                    .lines()
                    .any(|line| line.contains("removing identical section")
                        && line.ends_with(section)),
                "{mode}: {section} not folded:\n{report}"
            );
        }
        assert_eq!(relative(&exe), relative(&unfolded) - 1, "{mode}");
    }
}
