#![cfg(target_os = "linux")]
//! Round-3 backlog sweep: rules from recently repaired ff79dcc5d:CORRECTNESS-BACKLOG.md
//! entries (F1700–F2050), probed on the instances their repros did not cover.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_tools::{available, readelf_stdout};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("bald-audit3-sweep-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Dir(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    /// Assemble `text` for `triple` with `llvm-mc` into `name`.
    fn asm(&self, triple: &str, name: &str, text: &str) -> PathBuf {
        let src = self.path(&format!("{name}.s"));
        std::fs::write(&src, text).unwrap();
        let obj = self.path(name);
        let out = Command::new("llvm-mc")
            .args(["-filetype=obj", &format!("-triple={triple}")])
            .arg(&src)
            .arg("-o")
            .arg(&obj)
            .output()
            .unwrap();
        assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
        obj
    }

    /// Run bald (GNU personality) with `args` and `-o <out>`.
    fn bald(&self, out: &str, args: &[&str], inputs: &[&Path]) -> (PathBuf, Output) {
        let path = self.path(out);
        let output = Command::new(bald_executable())
            .env("BALD_CACHE", "0")
            .args(args)
            .args(inputs)
            .arg("-o")
            .arg(&path)
            .output()
            .unwrap();
        (path, output)
    }

    fn bald_ok(&self, out: &str, args: &[&str], inputs: &[&Path]) -> PathBuf {
        let (path, output) = self.bald(out, args, inputs);
        assert!(output.status.success(), "bald {args:?}: {}", String::from_utf8_lossy(&output.stderr));
        path
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn tools_ok() -> bool {
    if !available("llvm-mc") {
        eprintln!("skipping: llvm-mc not available");
        return false;
    }
    true
}

/// Lines of `readelf -rW` that name `sym`.
fn relocs_naming(image: &Path, sym: &str) -> Vec<String> {
    readelf_stdout(&["-rW"], image)
        .lines()
        .filter(|l| l.split_whitespace().any(|w| w == sym))
        .map(str::to_string)
        .collect()
}

/// Value of the `.symtab` symbol `name`.
fn symbol_value(image: &Path, name: &str) -> u64 {
    readelf_stdout(&["-sW"], image)
        .lines()
        .find_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (f.len() >= 8 && f[7] == name).then(|| u64::from_str_radix(f[1], 16).unwrap())
        })
        .unwrap_or_else(|| panic!("no symbol {name}"))
}

/// End address (`sh_addr + sh_size`) of section `name`.
fn section_end(image: &Path, name: &str) -> u64 {
    readelf_stdout(&["-SW"], image)
        .lines()
        .find_map(|l| {
            let l = l.split_once(']')?.1;
            let f: Vec<&str> = l.split_whitespace().collect();
            (f.len() >= 5 && f[0] == name)
                .then(|| u64::from_str_radix(f[2], 16).unwrap() + u64::from_str_radix(f[4], 16).unwrap())
        })
        .unwrap_or_else(|| panic!("no section {name}"))
}

/// Severity: wrong-output.
/// GNU ld's i386 `zero_undefweak` rule (`elf_i386_check_relocs`, the same
/// test as x86-64's): in an executable (`bfd_link_executable`: non-PIE and
/// PIE), any non-GOT, non-PLT reference to an undefined weak symbol from a
/// `SEC_CODE` section makes the weak resolve to zero at link time for every
/// reference, GOT slots included. `call wk` / `.long wk - .` in `.text` is
/// such a reference (`R_386_PC32`): GNU ld 2.44 (`-m elf_i386`, with any
/// linked DSO) writes no `R_386_GLOB_DAT wk` for a `wk@GOT` load in either
/// `-no-pie` or `-pie` output, so the GOT slot stays a static 0. bald
/// applies the rule only to `R_386_32` (`ImportKind::WeakCodeZero` in
/// `bald-reloc-scan-i386`), so an `R_386_PC32` code reference leaves the GOT
/// slot loader-bound: `R_386_GLOB_DAT wk`, and an `LD_PRELOAD`ed or later
/// library definition of `wk` is seen by bald's program only. (x86-64 covers
/// `R_X86_64_PC32` in code and agrees with GNU.) Incomplete repair of F2033
/// (F1944 rule): the i386 repair covers `R_386_32` but not `R_386_PC32`.
#[test]
fn i386_code_pc32_reference_zeroes_undefined_weak_got_slot() {
    if !tools_ok() {
        return;
    }
    let d = Dir::new("i386weak");
    let lib_o = d.asm("i386-linux-gnu", "o.o", ".globl other\n.type other,@function\nother: ret\n");
    let lib = d.bald_ok("libo.so", &["-m", "elf_i386", "-shared"], &[&lib_o]);
    let main = d.asm(
        "i386-linux-gnu",
        "m.o",
        ".weak wk\n.globl _start\n.text\n_start: movl wk@GOT(%ebx),%edi\n call wk\n ret\n",
    );
    for mode in ["-no-pie", "-pie"] {
        let out = d.bald_ok(&format!("m{mode}"), &["-m", "elf_i386", mode], &[&main, &lib]);
        let glob_dat: Vec<String> =
            relocs_naming(&out, "wk").into_iter().filter(|l| l.contains("R_386_GLOB_DAT")).collect();
        assert!(glob_dat.is_empty(), "{mode}: GNU ld settles the GOT slot of `wk` to 0; bald wrote {glob_dat:?}");
    }
}

/// Severity: rejection.
/// GNU ld's rule for `--unresolved-symbols=ignore-*` (bfd generic): an
/// ignored strong undefined that still gets a dynamic symbol (`-E`,
/// `--dynamic-list`, `--export-dynamic-symbol`, or a linked DSO reference)
/// is an `UND` `.dynsym` entry; references that need no slot — a direct
/// absolute or PC-relative field in code or read-only data of a non-PIE
/// executable (`movl $s7,%eax`, `mov s7(%rip),%eax`, `.quad s7` in
/// `.rodata`, AArch64 `adrp`/`add`, RISC-V `lui`/`addi`) — are resolved to 0
/// with no dynamic relocation. GNU ld 2.44 does this on x86-64, i386, AArch64
/// and RISC-V. bald routes the exported ignored undefined through the
/// shared-library import slot classification (`bald-layout-dyn-imports`):
/// on x86-64/i386 it refuses the link "cannot refer directly to `s7', which
/// its shared library defines without a type" (no library defines `s7`); on
/// AArch64/RISC-V it creates a canonical PLT entry with an
/// `R_*_JUMP_SLOT s7` (and a DT_TEXTREL `ABS64` for a `.rodata` word), which
/// makes the program die at load under `-z now` ("symbol lookup error:
/// undefined symbol: s7") where GNU's runs. Incomplete repair of F2035
/// (F1832 rule): the GOT/PLT forms import correctly, direct forms do not.
#[test]
fn ignored_exported_undefined_direct_reference_links_without_import_slot() {
    if !tools_ok() {
        return;
    }
    let d = Dir::new("ignored");
    let lib_o = d.asm("x86_64-linux-gnu", "o.o", ".globl other\n.type other,@function\nother: ret\n");
    let lib = d.bald_ok("libo.so", &["-shared"], &[&lib_o]);
    let main = d.asm("x86_64-linux-gnu", "m.o", ".globl _start\n_start: movl $s7, %eax\n ret\n");
    let (out, output) = d.bald("x", &["-E", "--unresolved-symbols=ignore-all"], &[&main, &lib]);
    assert!(
        output.status.success(),
        "x86-64: GNU ld links (UND s7, field 0); bald: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(relocs_naming(&out, "s7").is_empty(), "x86-64: no dynamic relocation against s7");

    let lib_a = d.asm("aarch64-linux-gnu", "oa.o", ".globl other\n.type other,%function\nother: ret\n");
    let lib_a = d.bald_ok("liboa.so", &["-shared"], &[&lib_a]);
    let main_a =
        d.asm("aarch64-linux-gnu", "ma.o", ".globl _start\n_start: adrp x0, s7\n add x0, x0, :lo12:s7\n ret\n");
    let out = d.bald_ok("xa", &["-E", "--unresolved-symbols=ignore-all"], &[&main_a, &lib_a]);
    let relocs = relocs_naming(&out, "s7");
    assert!(relocs.is_empty(), "aarch64: GNU ld writes no dynamic relocation against s7; bald: {relocs:?}");
}

/// Severity: wrong-output.
/// GNU ld's default ELF scripts place an orphan writable `SHT_NOBITS`
/// section (`.noinit`, `.mybss`, x86-64 `.lbss` from clang
/// `-mcmodel=medium`) after `.bss` and before `. = ALIGN(...); _end = .;`, so
/// `_end` (and AArch64 `__bss_end__`, RISC-V `__BSS_END__`) lies at or past
/// the orphan's end for every target and output kind — also when the link
/// has no `.data`/`.bss` input at all (clang/llvm-mc objects carry no empty
/// `.data`/`.bss`). GNU ld 2.44: x86-64 `-no-pie` `.noinit` at 0x402000,
/// `_end` 0x402008 (and `-pie`, AArch64/RISC-V `-pie` alike). bald's
/// empty-data path computes the end symbols as if the image had no writable
/// data: x86-64 `-no-pie`/`-static` `_end` = 0x401008, at the end of `.text`
/// below the orphan; `-pie` (x86-64, AArch64, RISC-V) `_end` = the orphan's
/// start. Heap/BSS code starting at `_end` overlaps the orphan's storage.
/// Incomplete repair of F2039 (F1847/F1723 empty-data cursor), which ignores
/// orphan writable sections.
#[test]
fn end_symbol_covers_orphan_nobits_without_data_inputs() {
    if !tools_ok() {
        return;
    }
    let d = Dir::new("orphanend");
    let body = ".globl _start\n_start: nop\n.section .noinit,\"aw\",@nobits\n.zero 64\n";
    let cases: [(&str, &[&str]); 4] = [
        ("x86_64-linux-gnu", &["-no-pie"]),
        ("x86_64-linux-gnu", &["-pie"]),
        ("aarch64-linux-gnu", &["-pie"]),
        ("riscv64-linux-gnu", &["-pie"]),
    ];
    let mut failures = Vec::new();
    for (i, (triple, args)) in cases.iter().enumerate() {
        let obj = d.asm(triple, &format!("a{i}.o"), body);
        let out = d.bald_ok(&format!("x{i}"), args, &[&obj]);
        let end = symbol_value(&out, "_end");
        let orphan_end = section_end(&out, ".noinit");
        if end < orphan_end {
            failures.push(format!("{triple} {args:?}: _end {end:#x} < end of .noinit {orphan_end:#x}"));
        }
    }
    assert!(failures.is_empty(), "GNU ld puts _end past the orphan NOBITS section: {failures:#?}");
}
