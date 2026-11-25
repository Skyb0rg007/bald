#![cfg(target_os = "linux")]
use crate::support::{Linker, Work};

impl Work {
    /// The output's code and data section names, sorted (duplicates kept).
    fn content_sections(&self, file: &str) -> Vec<String> {
        let out = self.ok("llvm-objdump", &["-h", file]);
        let mut names: Vec<String> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|line| line.split_whitespace().nth(1).map(str::to_owned))
            .filter(|name| [".text", ".data", ".rodata", ".bss"].iter().any(|p| name.starts_with(p)))
            .collect();
        names.sort();
        names
    }
}

/// Assembly in the shape `gcc -O2 -ffunction-sections -fdata-sections`
/// produces: one section per function and per variable, each with CFI.
const SPLIT_SECTIONS: &str = "\
.section .text._start,\"ax\",@progbits
.globl _start
_start:
  .cfi_startproc
  call keep
  call other
  movl var(%rip), %eax
  movl konst(%rip), %eax
  movl zero(%rip), %eax
  ret
  .cfi_endproc
.section .text.keep,\"ax\",@progbits
.globl keep
keep:
  .cfi_startproc
  ret
  .cfi_endproc
.section .text.other,\"ax\",@progbits
.globl other
other:
  .cfi_startproc
  ret
  .cfi_endproc
.section .text.dead,\"ax\",@progbits
.globl dead
dead:
  .cfi_startproc
  ret
  .cfi_endproc
.section .data.var,\"aw\",@progbits
.globl var
var:
  .long 1
.section .rodata.konst,\"a\",@progbits
.globl konst
konst:
  .long 2
.section .bss.zero,\"aw\",@nobits
.globl zero
zero:
  .zero 4
";

/// LLD's `--unique` gives every orphan input section its own output section but
/// still names it as LLD names any output section (`getOutputSectionName`):
/// `.text.keep` becomes a second `.text`, `.data.var` a `.data`,
/// `.rodata.konst` a `.rodata`, `.bss.zero` a `.bss` (GNU ld 2.44, whose
/// built-in script names these sections, keeps them all in one `.text` etc.;
/// bald run as GNU ld agrees).
#[test]
fn lld_unique_keeps_output_section_names() {
    let Some(w) = Work::new(&["llvm-mc", "llvm-objdump"]) else {
        return;
    };
    w.asm("a.o", SPLIT_SECTIONS);
    w.ld_ok(Linker::Reference, &["--unique", "a.o", "-o", "ref"]);
    w.ld_ok(Linker::Bald, &["--unique", "a.o", "-o", "bald"]);
    let reference = w.content_sections("ref");
    assert!(
        reference.iter().filter(|n| *n == ".text").count() >= 4 && reference.contains(&".data".to_owned()),
        "LLD 23 names unique sections .text/.data/...: {reference:?}"
    );
    let bald = w.content_sections("bald");
    assert_eq!(bald, reference, "bald's --unique output section names differ from LLD 23's");
}

/// `--why-live=SYM` reports the chain of references that keeps SYM after
/// `--gc-sections`. LLD 23 follows real liveness edges: for `keep`, called from
/// the entry point, it prints `referenced by: a.o:(.text._start)` / `contained
/// live symbol: a.o:(_start) (entry point)`. `.eh_frame` is no such edge (an
/// FDE never keeps its function alive; `dead`'s FDE is dropped with it).
#[test]
fn lld_why_live_does_not_blame_eh_frame() {
    let Some(w) = Work::new(&["llvm-mc"]) else {
        return;
    };
    w.asm("a.o", SPLIT_SECTIONS);
    let report = |linker: Linker, out: &str| {
        let result = w.ld_ok(linker, &["--gc-sections", "--why-live=keep", "a.o", "-o", out]);
        String::from_utf8_lossy(&result.stdout).into_owned() + &String::from_utf8_lossy(&result.stderr)
    };
    let reference = report(Linker::Reference, "ref");
    assert!(
        reference.contains("_start") && !reference.contains(".eh_frame"),
        "LLD 23 traces keep to the entry point:\n{reference}"
    );
    let bald = report(Linker::Bald, "bald");
    assert!(
        !bald.contains(".eh_frame") && bald.contains("_start"),
        "bald's --why-live blames .eh_frame instead of the caller _start:\n{bald}"
    );
    w.asm(
        "unwind.o",
        ".section .text._start,\"ax\",@progbits\n.globl _start\n_start: call keep; ret\n\
         .section .text.keep,\"ax\",@progbits\n.globl keep\nkeep:\n.cfi_startproc\n\
         .cfi_personality 0x1b, personality\n.cfi_lsda 0x1b, lsda\nret\n.cfi_endproc\n\
         .section .text.personality,\"ax\",@progbits\n.globl personality\npersonality: ret\n\
         .section .gcc_except_table.keep,\"a\",@progbits\n.globl lsda\nlsda: .long 0\n",
    );
    for symbol in ["personality", "lsda"] {
        let flag = format!("--why-live={symbol}");
        let reference = w.ld_ok(Linker::Reference, &["--gc-sections", &flag, "unwind.o", "-o", "unwind-ref"]);
        let reference = String::from_utf8_lossy(&reference.stdout);
        assert!(reference.contains(".eh_frame"), "LLD retains the unwind dependency {symbol}: {reference}");
        let output = w.ld_ok(Linker::Bald, &["--gc-sections", &flag, "unwind.o", "-o", "unwind-bald"]);
        let output = String::from_utf8_lossy(&output.stdout);
        if symbol == "personality" {
            assert!(output.contains(".eh_frame"), "CIE personality root is meaningful: {output}");
        } else {
            assert!(
                output.contains(".text.keep") && output.contains("_start") && !output.contains(".eh_frame"),
                "a live function keeps its LSDA through the FDE: {output}"
            );
        }
    }
}

/// With `--gdb-index` and no `.debug_info` in the output, LLD 23 silently
/// writes no `.gdb_index` and the link succeeds, also under `--fatal-warnings`.
#[test]
fn lld_gdb_index_without_debug_info_links_under_fatal_warnings() {
    let Some(w) = Work::new(&["llvm-mc"]) else {
        return;
    };
    w.asm("a.o", SPLIT_SECTIONS);
    let args = ["--gdb-index", "--fatal-warnings", "a.o", "-o"];
    let reference = w.ld(Linker::Reference, &[&args[..], &["ref"]].concat());
    assert!(reference.status.success(), "LLD 23 links:\n{}", String::from_utf8_lossy(&reference.stderr));
    let bald = w.ld(Linker::Bald, &[&args[..], &["bald"]].concat());
    assert!(
        bald.status.success(),
        "bald fails a --gdb-index --fatal-warnings link without debug info:\n{}",
        String::from_utf8_lossy(&bald.stderr)
    );
    let sections = w.ok("llvm-objdump", &["-h", "bald"]);
    assert!(!String::from_utf8_lossy(&sections.stdout).contains(".gdb_index"));
}
