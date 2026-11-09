#![cfg(target_os = "linux")]
//! Round-34 audit of GNU ld option effects on the output (GNUOPTS): what
//! bald's GNU personality writes for an option, against GNU ld 2.42 (and
//! 2.44 for the options it added).

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit34-gnuopts-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn driver(dir: &Path) -> PathBuf {
    let link = dir.join("ld");
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    link
}

fn assemble_for(dir: &Path, triple: &str, name: &str, source: &str) -> PathBuf {
    let src = dir.join(format!("{name}.s"));
    std::fs::write(&src, format!("{source}\n.section .note.GNU-stack,\"\",@progbits\n")).unwrap();
    let obj = dir.join(format!("{name}.o"));
    // Older LLVM assemblers emit legacy GOT32 for calls and ALU forms;
    // GNU as emits the GOT32X contract these GNU-relaxation tests exercise.
    let mut command = if triple == "i386-linux-gnu" {
        let mut command = Command::new("as");
        command.arg("--32");
        command
    } else {
        let mut command = Command::new("llvm-mc");
        command.args(["-filetype=obj", "-triple", triple]);
        command
    };
    let out = command.arg(&src).arg("-o").arg(&obj).output().unwrap();
    assert!(out.status.success(), "assembler: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

fn assemble(dir: &Path, name: &str, source: &str) -> PathBuf {
    assemble_for(dir, "x86_64-linux-gnu", name, source)
}

fn link(dir: &Path, args: &[&str]) -> Output {
    Command::new(driver(dir)).current_dir(dir).env("BALD_CACHE", "0").args(args).output().unwrap()
}

fn linked(dir: &Path, args: &[&str]) -> String {
    let out = link(dir, args);
    assert!(out.status.success(), "bald as ld {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn tool(name: &str, args: &[&str], image: &Path) -> String {
    let out = Command::new(name).args(args).arg(image).output().unwrap();
    assert!(out.status.success(), "{name}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

/// Raw instruction bytes of the disassembly of `image`, one string per instruction.
fn instruction_bytes(image: &Path) -> Vec<String> {
    tool("llvm-objdump", &["-d", "--no-print-imm-hex"], image)
        .lines()
        .filter_map(|line| {
            let (addr, rest) = line.trim_start().split_once(": ")?;
            addr.bytes().all(|b| b.is_ascii_hexdigit()).then_some(())?;
            Some(rest.split('\t').next()?.trim().to_owned())
        })
        .collect()
}

/// Severity: wrong-output (low: `.symtab` names a linker-made symbol wrongly).
/// Reference: GNU ld's `-z unique-symbol` renames duplicated *input* local
/// symbols (bfd `elf_link_input_bfd`, `flinfo->local_hash`); the locals the
/// linker writes itself (`_DYNAMIC`, `_GLOBAL_OFFSET_TABLE_`,
/// `__GNU_EH_FRAME_HDR`) keep their names. GNU ld 2.42 `ld -shared -z
/// unique-symbol a.o` writes `_DYNAMIC`, as without the option.
/// Repro: `printf 'loc: ret\n' | as -o a.o; ld -shared -z unique-symbol a.o -o
/// x; readelf -s x | grep DYNAMIC` → bald `_DYNAMIC.0` (gcc-linked programs:
/// `_DYNAMIC.0` too).
/// Offender: bald-layout-assign/src/lib.rs, where `number_locals` runs after
/// the linker's `metadata_locals` chunk has been appended to the per-file
/// local chunks.
#[test]
fn a34_gnuopts_02_unique_symbol_keeps_linker_made_local_names() {
    let dir = scratch("unique");
    assemble(&dir, "a", ".text\nloc: ret\n.globl f\nf: ret\n");
    linked(&dir, &["-shared", "-z", "unique-symbol", "a.o", "-o", "out"]);
    let syms = tool("llvm-readelf", &["-s", "-W"], &dir.join("out"));
    let names: Vec<&str> = syms.lines().filter_map(|line| line.split_whitespace().nth(7)).collect();
    assert!(names.contains(&"loc.0"), "input local not numbered: {syms}");
    assert!(names.contains(&"_DYNAMIC"), "linker-made _DYNAMIC renamed: {syms}");
}

/// Severity: acceptance (an invalid ordering file is accepted).
/// Reference: GNU ld 2.44's `--section-ordering-file` only orders sections
/// within output sections the (default) script already has (ldlang.c: "error:
/// output section '.text.hot' must already exist"), and fails the link.
/// Repro: `printf '.text.hot : { *(.text.c) }\n' > o.txt; ld
/// --section-ordering-file o.txt a.o` → GNU ld 2.44 "o.txt:1: error: output
/// section '.text.hot' must already exist", rc 1; bald links and makes a
/// `.text.hot` output section.
/// Offender: bald-layout-bin-ordering/src/section_order.rs `fragment` (its
/// "must already exist" check passes for an output section the ordering
/// file itself introduced).
#[test]
fn a34_gnuopts_03_section_ordering_file_refuses_a_new_output_section() {
    let dir = scratch("ordnew");
    assemble(&dir, "a", ".globl _start\n_start: ret\n.section .text.c,\"ax\"\nc: ret\n");
    std::fs::write(dir.join("o.txt"), ".text.hot : { *(.text.c) }\n").unwrap();
    let out = link(&dir, &["--section-ordering-file", "o.txt", "a.o", "-o", "out"]);
    assert!(!out.status.success(), "bald accepted an ordering file naming a new output section");
}

/// Severity: wrong-output (code moved into a writable data section).
/// Reference: GNU ld 2.44 inserts each `--section-ordering-file` statement
/// at the head of the named output section of its default script; input
/// sections still go to the first statement that matches them in script
/// order, so `.data : { *(.text.b) }` does not take `.text.b` from the
/// earlier `.text : { ... *(.text .text.*) }`. GNU ld 2.44 leaves `tb` in
/// `.text` (0x401004).
/// Repro: `printf '.data : { *(.text.b) }\n' > o.txt; ld
/// --section-ordering-file o.txt a.o` → bald puts `.text.b` in `.data` and
/// makes the data segment RWX ("LOAD segment ... has RWX permissions").
/// Offender: bald-layout-bin-ordering/src/section_order.rs `fragment`, which
/// lets the fragment's pattern claim sections before the default script's
/// earlier statements.
#[test]
fn a34_gnuopts_04_section_ordering_file_keeps_script_match_order() {
    let dir = scratch("ordprec");
    assemble(
        &dir,
        "a",
        ".globl _start\n_start: ret\n.section .text.b,\"ax\"\n.globl tb\ntb: ret\n.data\n.globl d\nd: .quad 1\n",
    );
    std::fs::write(dir.join("o.txt"), ".data : { *(.text.b) }\n").unwrap();
    linked(&dir, &["--section-ordering-file", "o.txt", "a.o", "-o", "out"]);
    let sections = tool("llvm-readelf", &["-S", "-W"], &dir.join("out"));
    let text = sections.lines().find(|line| line.contains(" .text ")).unwrap().to_owned();
    let syms = tool("llvm-readelf", &["-s", "-W"], &dir.join("out"));
    let tb = syms.lines().find(|line| line.ends_with(" tb")).unwrap();
    let addr = u64::from_str_radix(tb.split_whitespace().nth(1).unwrap(), 16).unwrap();
    let fields: Vec<&str> = text.split_whitespace().collect();
    let pos = fields.iter().position(|f| *f == ".text").unwrap();
    let start = u64::from_str_radix(fields[pos + 2], 16).unwrap();
    let size = u64::from_str_radix(fields[pos + 4], 16).unwrap();
    assert!((start..start + size).contains(&addr), "tb at {addr:#x} left .text ({text})");
}

/// Severity: wrong-output (low: equivalent code, different bytes).
/// Reference: GNU ld (elf64-x86-64.c `elf_x86_64_convert_load_reloc`) turns a
/// non-PIC `mov foo@GOTPCREL(%rip), %reg` (`R_X86_64_REX_GOTPCRELX` /
/// `R_X86_64_GOTPCRELX`) into `mov $foo, %reg` (`48 c7 c0`, `c7 c0`), using
/// `lea foo(%rip)` only for PIC output; GNU ld 2.42 and 2.44 both do. (LLD
/// always uses `lea`.)
/// Repro: `printf '.globl _start\n_start: movq g@GOTPCREL(%%rip),%%rax\n movl
/// g@GOTPCREL(%%rip),%%eax\ng: ret\n' | as -o a.o; ld a.o; objdump -d a.out`
/// → GNU `48 c7 c0 ..`/`c7 c0 ..`; bald `48 8d 05 ..`/`8d 05 ..`.
/// Offender: bald-x86-got-relax `gotpcrel_reach`, which picks the immediate
/// only for absolute symbols or out-of-reach targets in both personalities.
#[test]
fn a34_gnuopts_05_gnu_non_pic_gotpcrelx_mov_becomes_mov_immediate() {
    let dir = scratch("movimm");
    assemble(
        &dir,
        "a",
        ".globl _start\n_start: movq g@GOTPCREL(%rip), %rax\n movl g@GOTPCREL(%rip), %eax\n ret\ng: ret\n",
    );
    linked(&dir, &["a.o", "-o", "out"]);
    let insns = instruction_bytes(&dir.join("out"));
    assert!(insns[0].starts_with("48 c7 c0"), "movq: {insns:?}");
    assert!(insns[1].starts_with("c7 c0"), "movl: {insns:?}");
}

/// Severity: wrong-output (low: GOT loads kept where GNU ld writes direct code).
/// Reference: GNU ld's i386 back end (elf32-i386.c `elf_i386_convert_load_reloc`)
/// converts `call *foo@GOT(%ebx)` / `jmp *foo@GOT(%ebx)` (`R_386_GOT32X`)
/// against a locally bound function to `addr32 call foo` / `jmp foo; nop`
/// (PIC and non-PIC alike; `-z call-nop=` picks the padding), as the x86-64
/// back end does for `GOTPCRELX`. GNU ld 2.42: `-pie` and plain executables.
/// Repro: `printf '.globl _start\n_start: call *f@GOT(%%ebx)\n jmp
/// *f@GOT(%%ebx)\n.globl f\nf: ret\n' | as --32 -o a.o; ld -m elf_i386 -pie
/// a.o; objdump -d a.out` → GNU `67 e8 ..` and `e9 .. 90`; bald `ff 93 ..`,
/// `ff a3 ..` with a GOT slot.
/// Offender: bald's i386 GOT32X relaxation (bald-reloc-scan-i386 /
/// bald-output-apply-i386), which only rewrites `mov` to `lea`.
#[test]
fn a34_gnuopts_07_i386_got32x_call_and_jump_become_direct() {
    let dir = scratch("i386call");
    assemble_for(
        &dir,
        "i386-linux-gnu",
        "a",
        ".globl _start\n_start: call *f@GOT(%ebx)\n jmp *f@GOT(%ebx)\n.globl f\nf: ret\n",
    );
    let relocations = tool("llvm-readelf", &["-r", "-W"], &dir.join("a.o"));
    assert_eq!(relocations.matches("R_386_GOT32X").count(), 2, "{relocations}");
    for mode in [&[][..], &["-pie"][..]] {
        let mut args = vec!["-m", "elf_i386"];
        args.extend_from_slice(mode);
        args.extend_from_slice(&["a.o", "-o", "out"]);
        linked(&dir, &args);
        let insns = instruction_bytes(&dir.join("out"));
        assert!(!insns[0].starts_with("ff 93") && !insns[1].starts_with("ff a3"), "{mode:?}: {insns:?}");
    }
}

/// Severity: wrong-output (low: GOT loads kept where GNU ld writes immediates).
/// Reference: GNU ld's i386 back end converts non-PIC `R_386_GOT32X` loads
/// against a locally bound symbol to immediates: `mov foo@GOT(%ebx), %eax` →
/// `mov $foo, %eax` (`c7 c0`), `test %eax, foo@GOT(%ebx)` → `test $foo, %eax`
/// (`f7 c0`), `add foo@GOT(%ebx), %eax` → `add $foo, %eax` (`81 c0`), and the
/// base-register-less `mov foo@GOT, %eax` likewise. GNU ld 2.42 (`-m
/// elf_i386`, no `-pie`).
/// Repro: `printf '.globl _start\n_start: movl g@GOT(%%ebx),%%eax\n testl
/// %%eax,g@GOT(%%ebx)\n addl g@GOT(%%ebx),%%eax\ng: ret\n' | as --32 -o a.o;
/// ld -m elf_i386 a.o` → GNU `c7 c0`, `f7 c0`, `81 c0`; bald `8d 83` (lea
/// GOTOFF), `85 83`, `03 83`.
/// Offender: bald's i386 GOT32X relaxation, which never chooses the
/// immediate forms.
#[test]
fn a34_gnuopts_08_i386_non_pic_got32x_loads_become_immediates() {
    let dir = scratch("i386imm");
    assemble_for(
        &dir,
        "i386-linux-gnu",
        "a",
        ".globl _start\n_start: movl g@GOT(%ebx), %eax\n testl %eax, g@GOT(%ebx)\n addl g@GOT(%ebx), %eax\n ret\ng: ret\n",
    );
    let relocations = tool("llvm-readelf", &["-r", "-W"], &dir.join("a.o"));
    assert_eq!(relocations.matches("R_386_GOT32X").count(), 3, "{relocations}");
    linked(&dir, &["-m", "elf_i386", "a.o", "-o", "out"]);
    let insns = instruction_bytes(&dir.join("out"));
    assert!(insns[0].starts_with("c7 c0"), "mov: {insns:?}");
    assert!(insns[1].starts_with("f7 c0"), "test: {insns:?}");
    assert!(insns[2].starts_with("81 c0"), "add: {insns:?}");
}

/// Severity: acceptance under `--fatal-warnings` (missing warning).
/// Reference: GNU ld (elflink.c, when it sets `DF_TEXTREL`) warns "GNU
/// indirect functions with DT_TEXTREL may result in a segfault at runtime;
/// recompile with -fPIE" (`-fPIC` for `-shared`) when the output has text
/// relocations and IFUNC resolvers run by the loader (IRELATIVE), because
/// the resolver may run before the text is made writable again. GNU ld 2.42
/// warns for `-pie -z notext` (and plain `-pie`), and `--fatal-warnings`
/// fails the link.
/// Repro: `printf '.globl _start\n_start: call ifn\n.type
/// ifn,@gnu_indirect_function\n.globl ifn\nifn: ret\n.section .rodata\n.quad
/// ifn\n' | as -o a.o; ld -pie -z notext --fatal-warnings a.o` → GNU rc 1 with
/// that warning; bald rc 0, no warning.
/// Offender: bald's DT_TEXTREL decision (no IFUNC-specific diagnostic).
#[test]
fn a34_gnuopts_09_textrel_with_ifunc_warns() {
    let dir = scratch("ifunctextrel");
    assemble(
        &dir,
        "a",
        ".globl _start\n_start: call ifn\n ret\n.type ifn,@gnu_indirect_function\n.globl ifn\nifn: ret\n.section .rodata,\"a\"\n.quad ifn\n",
    );
    let out = link(&dir, &["-pie", "-z", "notext", "--fatal-warnings", "a.o", "-o", "out"]);
    assert!(!out.status.success(), "no IFUNC DT_TEXTREL warning: {}", String::from_utf8_lossy(&out.stderr));
}

/// Severity: wrong-output (dynamic relocations no loader will process).
/// Reference: with `--no-dynamic-linker` GNU ld resolves undefined weak
/// symbols to zero at link time even when shared libraries are linked: GNU
/// ld 2.42 (x86-64, i386) and 2.44 (AArch64) write no `GLOB_DAT`/`JUMP_SLOT`/
/// absolute dynamic relocation and no `.dynsym` entry for them, in `-pie`
/// and non-PIE links (and say "-z dynamic-undefined-weak ignored").
/// Repro: `printf '.weak wk,wf\n.globl _start\n_start: movq
/// wk@GOTPCREL(%%rip),%%rax\n call wf@PLT\n.data\n.quad wk\n' | as -o a.o;
/// ld -shared e.o -o libe.so; ld --no-dynamic-linker -pie a.o libe.so` →
/// GNU no relocations; bald `R_X86_64_GLOB_DAT wk`, `R_X86_64_64 wk`,
/// `R_X86_64_JUMP_SLOT wf`.
/// Offender: the GNU-mode undefined-weak binding policy, which keys
/// dynamic-ness on DSO inputs and ignores `--no-dynamic-linker`.
#[test]
fn a34_gnuopts_10_no_dynamic_linker_resolves_undefined_weak_to_zero() {
    let dir = scratch("nointerpweak");
    assemble(&dir, "e", ".globl ext\n.type ext,@function\next: ret\n");
    linked(&dir, &["-shared", "e.o", "-soname", "libe.so", "-o", "libe.so"]);
    assemble(
        &dir,
        "a",
        ".weak wk, wf\n.globl _start\n_start: movq wk@GOTPCREL(%rip), %rax\n call wf@PLT\n ret\n.data\n.quad wk\n",
    );
    for mode in [&["-pie"][..], &[][..]] {
        let mut args = vec!["--no-dynamic-linker"];
        args.extend_from_slice(mode);
        args.extend_from_slice(&["a.o", "libe.so", "-o", "out"]);
        linked(&dir, &args);
        let relocs = tool("llvm-readelf", &["-r", "-W"], &dir.join("out"));
        assert!(!relocs.contains(" wk") && !relocs.contains(" wf"), "{mode:?}: {relocs}");
    }
}

/// Severity: wrong-output (segment layout ignores the option).
/// Reference: GNU ld 2.43 added `--rosegment`: with `-z separate-code` (the
/// x86-64 default) it makes one read-only segment instead of two, so the
/// ELF headers share the code segment and the read-only sections (`.interp`,
/// `.dynsym`, `.rodata`, ...) follow the text in a single R segment. GNU ld
/// 2.44 `ld --rosegment a.o`: LOADs `R E` (headers + `.text`), `R`
/// (`.rodata`), `RW`.
/// Repro: `printf '.globl _start\n_start: ret\n.section .rodata\n.long
/// 1\n.data\n.long 2\n' | as -o a.o; ld --rosegment a.o; readelf -l a.out` →
/// bald four LOADs (`R` headers, `R E`, `R`, `RW`), as without the option.
/// Offender: bald-elf-link-options/src/lib.rs, which derives the GNU
/// personality's `rosegment` from `-z separate-code` alone and drops
/// `--rosegment`.
#[test]
fn a34_gnuopts_11_rosegment_merges_read_only_segments() {
    let dir = scratch("rosegment");
    assemble(&dir, "a", ".globl _start\n_start: ret\n.section .rodata,\"a\"\n.long 1\n.data\n.long 2\n");
    linked(&dir, &["--rosegment", "a.o", "-o", "out"]);
    let phdrs = tool("llvm-readelf", &["-l", "-W"], &dir.join("out"));
    let loads = phdrs.lines().filter(|line| line.trim_start().starts_with("LOAD")).count();
    assert_eq!(loads, 3, "{phdrs}");
}
