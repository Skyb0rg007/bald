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

/// Severity: rejection (a link GNU ld completes is refused).
/// Reference: GNU ld reads an archive named by `-R`/`--just-symbols` as an
/// ordinary archive (ldlang.c `load_symbols` does not apply the
/// symbols-only flag to archive members): the members a reference needs are
/// extracted and linked normally. GNU ld 2.42 and 2.44: `ld u.o -R libb.a`
/// links, `bf` is defined in `.text` from the member.
/// Repro: `ar rcs libb.a b.o; ld u.o -R libb.a` → bald "--just-symbols
/// libb.a: not a supported 64-bit ELF file".
/// Offender: bald-elf-driver-inputs/src/lib.rs (the `--just-symbols` reader
/// accepts only ELF objects/executables).
#[test]
fn a34_gnuopts_12_just_symbols_archive_is_read_as_an_archive() {
    let dir = scratch("jsarchive");
    assemble(&dir, "b", ".text\n.globl bf\n.type bf,@function\nbf: ret\n");
    let ar = Command::new("llvm-ar").current_dir(&dir).args(["rcs", "libb.a", "b.o"]).output().unwrap();
    assert!(ar.status.success());
    assemble(&dir, "u", ".globl _start\n_start: call bf\n ret\n");
    let out = link(&dir, &["u.o", "-R", "libb.a", "-o", "out"]);
    assert!(out.status.success(), "-R archive refused: {}", String::from_utf8_lossy(&out.stderr));
}

/// Severity: wrong-output (low: code-size/relaxation divergence on nearly
/// every GNU-assembled object).
/// Reference: GNU ld 2.44 (`loongarch64-linux-gnu-ld`) relaxes a
/// `pcalau12i`+`addi.d` pair (`la.local`, `R_LARCH_PCALA_HI20/LO12` with
/// `R_LARCH_RELAX`) to `pcaddi` when the target is within ±2 MiB, whatever
/// other (empty) sections the object has; bald does too, except when an
/// empty writable section such as the empty `.bss` that GNU as always
/// emits is present, in which case nothing aimed at another segment is
/// relaxed.
/// Repro: `printf '.text\n.globl _start\n_start:\n la.local $a0, d\n
/// ret\n.data\nd: .word 1\n.bss\n' | llvm-mc -triple=loongarch64
/// -mattr=+relax -filetype=obj -o a.o; ld -m elf64loongarch a.o; objdump -d`
/// → bald `pcalau12i`+`addi.d` (without the `.bss` line: `pcaddi`); GNU ld
/// 2.44 `pcaddi` for the GNU-as object of the same source.
/// Offender: the LoongArch relaxation planner's distance margin
/// (bald-layout-relax-loongarch64 `plan_section` → bald-layout-relax-drift
/// `Drift::margin`), which yields no margin for the cross-segment target.
#[test]
fn a34_gnuopts_14_loongarch_relaxation_survives_an_empty_bss() {
    let dir = scratch("labss");
    let src = dir.join("a.s");
    std::fs::write(&src, ".text\n.globl _start\n_start:\n la.local $a0, d\n ret\n.data\nd: .word 1\n.bss\n").unwrap();
    let out = Command::new("llvm-mc")
        .args(["-triple=loongarch64", "-mattr=+relax", "-filetype=obj", "-o"])
        .arg(dir.join("a.o"))
        .arg(&src)
        .output()
        .unwrap();
    assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
    linked(&dir, &["-m", "elf64loongarch", "a.o", "-o", "out"]);
    let insns = instruction_bytes(&dir.join("out"));
    // pcaddi $a0, N is 0x18000004 | N << 5: its top byte is 0x18 (little endian last).
    assert!(insns[0].ends_with("18"), "la.local not relaxed to pcaddi: {insns:?}");
}

/// Severity: rejection (a link GNU ld completes is refused).
/// Reference: in an x86-64 PIE under `-z nocopyreloc`, GNU ld 2.42 keeps a
/// code `R_X86_64_PC32` reference to a shared library's variable (`movl
/// v(%rip),%eax`, what `-fPIE` code emits) as a dynamic `R_X86_64_PC32 v-4`
/// text relocation (DT_TEXTREL, "creating DT_TEXTREL in a PIE"), as it does
/// for the same word in data; only a position-dependent executable is
/// refused ("can not be used when making a PDE object"), and `-z text`
/// refuses it.
/// Repro: `printf '.globl _start\n_start: movl v(%%rip),%%eax\n ret\n' | as
/// -o a.o; ld -pie -z nocopyreloc a.o libl.so` → GNU links (`R_X86_64_PC32
/// v - 4`, TEXTREL); bald "-z nocopyreloc: input requires a COPY relocation;
/// recompile with -fPIC".
/// Offender: the GNU-mode `-z nocopyreloc` import rule (Y32-1's
/// `nocopy_object_word` covers absolute words only, not PC-relative code).
#[test]
fn a34_gnuopts_15_pie_nocopyreloc_keeps_pc32_as_text_relocation() {
    let dir = scratch("nocopypc32");
    assemble(&dir, "l", ".data\n.globl v\n.type v,@object\n.size v,4\nv: .long 1\n");
    linked(&dir, &["-shared", "l.o", "-soname", "libl.so", "-o", "libl.so"]);
    assemble(&dir, "a", ".globl _start\n_start: movl v(%rip), %eax\n ret\n");
    linked(&dir, &["-pie", "-z", "nocopyreloc", "a.o", "libl.so", "-o", "out"]);
    let relocs = tool("llvm-readelf", &["-r", "-W"], &dir.join("out"));
    assert!(relocs.contains("R_X86_64_PC32"), "{relocs}");
}

/// Severity: wrong-output (low: section order of every IBT-enabled program).
/// Reference: GNU ld's x86 default script lays out `.plt`, `.plt.got`,
/// `.plt.sec`, then `.text`; with `-z ibtplt` (or IBT-marked inputs, as
/// every Ubuntu `gcc -fcf-protection` object is) GNU ld 2.42 puts the
/// second PLT `.plt.sec` right after `.plt`, before `.text`.
/// Repro: `ld -z ibtplt m.o libl.so; readelf -S a.out` → GNU `.plt` 0x401000,
/// `.plt.sec` 0x401030, `.text` 0x401050; bald `.plt`, `.text`, then
/// `.plt.sec` (also `gcc hi.c` with bald as `ld`: `.init .plt .text .plt.sec
/// .fini`).
/// Offender: the default-layout rank of the synthetic `.plt.sec`
/// (bald-layout-dyn-plt creates it; it is ordered like a code orphan after
/// `.text`).
#[test]
fn a34_gnuopts_16_plt_sec_precedes_text() {
    let dir = scratch("pltsec");
    assemble(&dir, "l", ".globl f\n.type f,@function\nf: ret\n");
    linked(&dir, &["-shared", "l.o", "-soname", "libl.so", "-o", "libl.so"]);
    assemble(&dir, "a", ".globl _start\n_start: call f@PLT\n ret\n");
    linked(&dir, &["-z", "ibtplt", "a.o", "libl.so", "-o", "out"]);
    let sections = tool("llvm-readelf", &["-S", "-W"], &dir.join("out"));
    let addr = |name: &str| {
        let line = sections.lines().find(|line| line.split_whitespace().any(|f| f == name)).unwrap();
        let fields: Vec<&str> = line.split_whitespace().collect();
        let pos = fields.iter().position(|f| *f == name).unwrap();
        u64::from_str_radix(fields[pos + 2], 16).unwrap()
    };
    assert!(addr(".plt.sec") < addr(".text"), "{sections}");
}

/// Severity: wrong-output (low: extra dynamic TLS slots and a
/// `__tls_get_addr` call where GNU ld uses the initial-exec slot).
/// Reference: GNU ld's x86-64 back end merges the TLS access models of a
/// symbol over the whole link (elf64-x86-64.c `elf_x86_64_scan_relocs`: "If
/// a TLS symbol is accessed using IE at least once, there is no point to use
/// dynamic model for it") and then relaxes its GD and TLSDESC sequences to
/// IE, even in a shared library. GNU ld 2.42 `-shared` with one object using
/// `tv@tlsgd`/`tv2@tlsdesc` and another `tv@gottpoff`/`tv2@gottpoff` (either
/// order): only `R_X86_64_TPOFF64 tv`, `R_X86_64_TPOFF64 tv2`; the GD code is
/// rewritten to `mov %fs:0,%rax; add tv@gottpoff(%rip),%rax`.
/// Repro: `ld -shared gd.o ie.o libtga.so` → bald also `R_X86_64_DTPMOD64
/// tv`, `R_X86_64_DTPOFF64 tv`, `R_X86_64_TLSDESC tv2`, GD code kept.
/// Offender: x86-64 TLS model selection in the relocation scan (GD/DESC→IE
/// only in executables).
#[test]
fn a34_gnuopts_17_shared_gd_relaxes_to_ie_when_ie_is_used() {
    let dir = scratch("tlsie");
    assemble(&dir, "t", ".globl __tls_get_addr\n.type __tls_get_addr,@function\n__tls_get_addr: ret\n");
    linked(&dir, &["-shared", "t.o", "-soname", "libtga.so", "-o", "libtga.so"]);
    assemble(
        &dir,
        "gd",
        ".globl f\nf:\n .byte 0x66\n leaq tv@tlsgd(%rip), %rdi\n .value 0x6666\n rex64 call __tls_get_addr@PLT\n leaq tv2@tlsdesc(%rip), %rax\n call *tv2@tlscall(%rax)\n ret\n",
    );
    assemble(
        &dir,
        "ie",
        ".globl g\ng: movq tv@gottpoff(%rip), %rax\n movq tv2@gottpoff(%rip), %rax\n ret\n.section .tdata,\"awT\",@progbits\n.globl tv, tv2\ntv: .long 1\ntv2: .long 2\n",
    );
    for objects in [["gd.o", "ie.o"], ["ie.o", "gd.o"]] {
        linked(&dir, &["-shared", objects[0], objects[1], "libtga.so", "-o", "out"]);
        let relocs = tool("llvm-readelf", &["-r", "-W"], &dir.join("out"));
        assert!(!relocs.contains("DTPMOD64") && !relocs.contains("TLSDESC"), "{relocs}");
        assert!(!relocs.contains("__tls_get_addr"), "{relocs}");
    }
}

/// Severity: wrong-output (fragment symbols missing; sort ignored).
/// Reference: GNU ld 2.44 parses `--section-ordering-file` statements as
/// linker-script output-section bodies and inserts them whole: symbol
/// assignments in them are defined (`.text : { hs = .; *(.text.d) he = .; }`
/// gives `hs`/`he` around `.text.d`) and sorting keywords apply
/// (`.text : { *(SORT(.text.*)) }` orders `.text.a .text.b .text.c`).
/// Repro: `printf '.text : { hs = .; *(.text.d) he = .; }\n' > o.txt; ld
/// --section-ordering-file o.txt a.o; nm a.out` → GNU `hs`/`he` defined;
/// bald neither (and `SORT(...)` keeps input order).
/// Offender: bald-layout-bin-ordering/src/section_order.rs `fragment` /
/// `FragmentRanks`, which keep only the fragments' input patterns as ranks.
#[test]
fn a34_gnuopts_18_section_ordering_fragment_assignments_and_sorting() {
    let dir = scratch("ordfrag");
    assemble(
        &dir,
        "a",
        ".globl _start\n_start: ret\n.section .text.c,\"ax\"\n.globl tc\ntc: ret\n.section .text.a,\"ax\"\n.globl ta\nta: ret\n.section .text.b,\"ax\"\n.globl tb\ntb: ret\n",
    );
    std::fs::write(dir.join("o.txt"), ".text : { hs = .; *(.text.a) he = .; }\n").unwrap();
    linked(&dir, &["--section-ordering-file", "o.txt", "a.o", "-o", "out"]);
    let syms = tool("llvm-nm", &[], &dir.join("out"));
    assert!(syms.lines().any(|l| l.ends_with(" hs")) && syms.lines().any(|l| l.ends_with(" he")), "{syms}");
    std::fs::write(dir.join("s.txt"), ".text : { *(SORT(.text.*)) }\n").unwrap();
    linked(&dir, &["--section-ordering-file", "s.txt", "a.o", "-o", "out2"]);
    let syms = tool("llvm-nm", &["-n"], &dir.join("out2"));
    let order: Vec<&str> =
        syms.lines().filter_map(|l| l.split_whitespace().nth(2)).filter(|n| matches!(*n, "ta" | "tb" | "tc")).collect();
    assert_eq!(order, ["ta", "tb", "tc"], "{syms}");
}

/// Severity: wrong-output (an x86-only property note on another target).
/// Reference: GNU ld's x86 `-z` keywords live in the x86 emulations
/// (elf-x86.em / elf-x86-64 only for LAM): on another emulation GNU ld says
/// "warning: -z lam-u48 ignored" and the output is unchanged (fatal under
/// `--fatal-warnings`). GNU ld 2.42 `-m elf_i386 -z lam-u48` (LAM is x86-64
/// only) and GNU ld 2.44 `aarch64-linux-gnu-ld -z indirect-extern-access`
/// write no `.note.gnu.property`; `-z mark-plt`/`-z ibt`/`-z shstk`/`-z
/// x86-64-v2` on AArch64 likewise only warn.
/// Repro: `ld -m elf_i386 -z lam-u48 a.o` → bald writes "x86 feature:
/// LAM_U48"; `ld -m aarch64linux -z indirect-extern-access a.o` → bald
/// writes "1_needed: indirect external access"; neither warns.
/// Offender: bald-args-values `handle_z`, which accepts every x86 keyword
/// for every target, and the property writer that then applies it.
#[test]
fn a34_gnuopts_19_x86_z_keywords_are_ignored_on_other_targets() {
    let dir = scratch("zfortarget");
    assemble_for(&dir, "i386-linux-gnu", "i", ".globl _start\n_start: ret\n");
    linked(&dir, &["-m", "elf_i386", "-z", "lam-u48", "i.o", "-o", "out32"]);
    // The inputs carry no property note, so any note is the option's.
    let notes = tool("llvm-readelf", &["-n"], &dir.join("out32"));
    assert!(!notes.contains("NT_GNU_PROPERTY_TYPE_0"), "i386 -z lam-u48: {notes}");
    assemble_for(&dir, "aarch64-linux-gnu", "a", ".globl _start\n_start: ret\n");
    linked(&dir, &["-m", "aarch64linux", "-z", "indirect-extern-access", "a.o", "-o", "out64"]);
    let notes = tool("llvm-readelf", &["-n"], &dir.join("out64"));
    assert!(!notes.contains("NT_GNU_PROPERTY_TYPE_0"), "aarch64 -z indirect-extern-access: {notes}");
}

#[test]
fn a34_gnuopts_19_unsupported_x86_keywords_warn_after_inferred_target_selection() {
    let dir = scratch("z-inferred-target");
    assemble_for(&dir, "aarch64-linux-gnu", "a", ".globl _start\n_start: ret\n");
    std::fs::copy(dir.join("a.o"), dir.join("ibt")).unwrap();
    let warning = linked(&dir, &["ibt", "-o", "named-input"]);
    assert!(!warning.contains("ignored"), "an input name is not a -z keyword: {warning}");
    for keyword in [
        "ibt",
        "ibtplt",
        "shstk",
        "mark-plt",
        "nomark-plt",
        "rewrite-endbr",
        "norewrite-endbr",
        "x86-64-v2",
        "lam-u48",
        "lam-u57",
        "indirect-extern-access",
        "noindirect-extern-access",
    ] {
        for before in [true, false] {
            let args =
                if before { vec!["-z", keyword, "a.o", "-o", "out"] } else { vec!["a.o", "-z", keyword, "-o", "out"] };
            let warning = linked(&dir, &args);
            assert!(warning.contains("ignored"), "-z {keyword}: {warning}");
            let notes = tool("llvm-readelf", &["-n"], &dir.join("out"));
            assert!(!notes.contains("NT_GNU_PROPERTY_TYPE_0"), "-z {keyword}: {notes}");
            let mut fatal = args;
            fatal.push("--fatal-warnings");
            assert!(!link(&dir, &fatal).status.success(), "-z {keyword}: ignored warning must be fatal");
        }
    }
    assemble_for(&dir, "i386-linux-gnu", "i", ".globl _start\n_start: ret\n");
    let warning = linked(&dir, &["-z", "lam-u48", "i.o", "-o", "out32"]);
    assert!(warning.contains("ignored"), "{warning}");
}
