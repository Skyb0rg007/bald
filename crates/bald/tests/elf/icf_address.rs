//! ICF and observable addresses: which sections may share an address
//! (address-significance across files, exports, data) and which unwind
//! differences keep identical code apart.

use bald_test_support_base::elf_core::{TestDir, output_ok, run};
use bald_test_support_base::elf_tools::readelf_stdout;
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
