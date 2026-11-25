//! Round-10 audit: linker scripts run as ld.lld, compared with LLD 23.
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_base::elf_tools::{available, clang_object, readelf_stdout};
use bald_test_support_lld::{Flavor, reference_lld};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Link with bald run as ld.lld (`lld == false`) or the reference LLD, in
/// `t`'s directory.
fn link(t: &TestDir, lld: bool, args: &[&str], out: &str) -> PathBuf {
    let mut command = if lld {
        reference_lld(Flavor::LdLld)
    } else {
        let ld_lld = t.path("ld.lld");
        if !ld_lld.exists() {
            std::os::unix::fs::symlink(bald_executable(), &ld_lld).unwrap();
        }
        let mut command = Command::new(ld_lld);
        command.env("BALD_CACHE", "0").arg("--no-fork");
        command
    };
    let image = t.path(out);
    let output = command.current_dir(t.path("")).args(args).arg("-o").arg(&image).output().unwrap();
    let who = if lld { "ld.lld" } else { "bald" };
    assert!(output.status.success(), "{who} {args:?}: {}", String::from_utf8_lossy(&output.stderr));
    image
}

/// Both images: (reference, bald).
fn link_both(t: &TestDir, args: &[&str], stem: &str) -> (PathBuf, PathBuf) {
    (link(t, true, args, &format!("{stem}.lld")), link(t, false, args, &format!("{stem}.bald")))
}

/// The name of the section a `.symtab` symbol is defined in (its st_shndx).
fn symbol_section(image: &Path, name: &str) -> String {
    let symbols = readelf_stdout(&["-sW"], image);
    let index = symbols
        .lines()
        .find_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            (f.len() >= 8 && f[7] == name).then(|| f[6].to_string())
        })
        .unwrap_or_else(|| panic!("{} has no symbol {name}", image.display()));
    let Ok(index) = index.parse::<usize>() else {
        return index;
    };
    readelf_stdout(&["-SW"], image)
        .lines()
        .find_map(|line| {
            let rest = line.trim_start().strip_prefix('[')?;
            let (number, rest) = rest.split_once(']')?;
            (number.trim().parse::<usize>().ok()? == index).then(|| rest.split_whitespace().next().unwrap().to_string())
        })
        .unwrap_or_else(|| panic!("{} has no section {index}", image.display()))
}

/// Severity: runtime. Input: real-script:static arena `INSERT AFTER .data` fragment (heap/arena carve-outs in RTOS/game-engine/allocator builds).
/// LLD 23 gives an output section with no input sections the allocation
/// and write flags of the section before it, wherever the description
/// comes from: `.heap (NOLOAD) : { . = ALIGN(16); __heap_start = .;
/// . += 0x10000; __heap_end = .; }` inserted after `.data` is `SHF_WRITE`
/// (`WA`) and sits in the read-write PT_LOAD. bald does this for a `-T`
/// script, but for an INSERT script it makes the section `A` only and puts
/// it in a PT_LOAD of its own with `R` permissions. ld.so maps that
/// zero-fill segment read-only, so the shared library's first store to its
/// arena kills the process with SIGSEGV (the kernel's executable loader
/// happens to map zero-fill pages writable, hiding it in programs run
/// directly).
#[test]
fn lld_insert_inputless_section_inherits_write_flag() {
    if !available("clang") {
        eprintln!("skipping: clang is missing");
        return;
    }
    let t = TestDir::new();
    let lib = clang_object(
        &t.path("arena.c"),
        "extern char __heap_start[], __heap_end[];\nint counter = 1;\n\
         long arena_fill(void) {\n  for (char *p = __heap_start; p < __heap_end; p++) *(volatile char *)p = 0x5a;\n\
         return (__heap_end - __heap_start) + __heap_start[7] + counter;\n}\n",
        &["-O1", "-fPIC"],
    );
    let main = clang_object(
        &t.path("main.c"),
        "#include <stdio.h>\nlong arena_fill(void);\nint main(void) { printf(\"%ld\\n\", arena_fill()); return 0; }\n",
        &["-O1"],
    );
    std::fs::write(
        t.path("heap.lds"),
        "SECTIONS {\n  .heap (NOLOAD) : {\n    . = ALIGN(16);\n    __heap_start = .;\n    . += 0x10000;\n\
         __heap_end = .;\n  }\n} INSERT AFTER .data;\n",
    )
    .unwrap();
    std::fs::create_dir_all(t.path("lld")).unwrap();
    std::fs::create_dir_all(t.path("bald")).unwrap();
    let args = ["-shared", "-soname", "libarena.so", "-T", "heap.lds", lib.to_str().unwrap()];
    link(&t, true, &args, "lld/libarena.so");
    link(&t, false, &args, "bald/libarena.so");
    let exe = t.path("main");
    let built = Command::new("clang")
        .arg(&main)
        .arg(format!("-L{}", t.path("lld").display()))
        .arg("-larena")
        .arg("-o")
        .arg(&exe)
        .output()
        .unwrap();
    assert!(built.status.success(), "clang: {}", String::from_utf8_lossy(&built.stderr));
    let run = |dir: &str| Command::new(&exe).env("LD_LIBRARY_PATH", t.path(dir)).output().unwrap();
    let lld = run("lld");
    assert!(lld.status.success(), "the LLD-linked library runs");
    let bald = run("bald");
    assert!(
        bald.status.success() && bald.stdout == lld.stdout,
        "bald's library ({:?}, {:?}) differs from LLD's ({:?}); bald's `.heap`/segments:\n{}{}",
        bald.status,
        String::from_utf8_lossy(&bald.stdout),
        String::from_utf8_lossy(&lld.stdout),
        readelf_stdout(&["-SW"], &t.path("bald/libarena.so"))
            .lines()
            .filter(|l| l.contains(".heap"))
            .collect::<String>(),
        readelf_stdout(&["-lW"], &t.path("bald/libarena.so"))
            .lines()
            .filter(|l| l.contains("LOAD"))
            .map(|l| format!("\n{l}"))
            .collect::<String>()
    );
}

/// Severity: wrong-output. Input: real-script:Linux 5.10/5.15 arch/arm64/kernel/vmlinux.lds.S (Android GKI, LLVM=1).
/// LLD 23 makes a symbol assigned outside any output section relative to
/// the last output section laid out before it. arm64's 5.10/5.15 kernel
/// script ends its text with `.got.plt : { *(.got.plt) }` (empty in a
/// kernel, so LLD drops it), then `. = ALIGN(SEGMENT_ALIGN); _etext = .;`
/// and `RO_DATA`'s `.rodata`: LLD defines `_etext` in `.text` (`nm`: `T`).
/// bald skips the dropped synthetic section forwards and defines `_etext`
/// in `.rodata` (`nm`: `R`/`D`), so `System.map`, `/proc/kallsyms` and
/// tools that classify kernel symbols by section (perf's kallsyms filter
/// keeps only T/W/D/B) see the end-of-text marker as data. An empty
/// user-named description in the same place is handled like LLD.
#[test]
fn lld_symbol_after_dropped_synthetic_section_stays_in_previous_section() {
    if !available("clang") {
        eprintln!("skipping: clang is missing");
        return;
    }
    let t = TestDir::new();
    let object = clang_object(
        &t.path("head.s"),
        ".section .head.text,\"ax\"\n.globl _text_entry\n_text_entry:\n  b start_kernel\n\
         .text\n.globl start_kernel\nstart_kernel:\n  adrp x0, _etext\n  ret\n\
         .section .rodata,\"a\"\n.globl banner\nbanner: .asciz \"Linux\"\n.data\n.quad 1\n",
        &["--target=aarch64-linux-gnu"],
    );
    std::fs::write(
        t.path("vmlinux.lds"),
        "OUTPUT_ARCH(aarch64)\nENTRY(_text)\nSECTIONS\n{\n . = 0xffff800008000000;\n\
         .head.text : { _text = .; KEEP(*(.head.text)) }\n\
         .text : ALIGN(0x00010000) {\n  _stext = .;\n  *(.text.hot .text.hot.*) *(.text .text.fixup)\n  *(.got)\n }\n\
         .got.plt : { *(.got.plt) }\n\
         ASSERT(SIZEOF(.got.plt) == 0 || SIZEOF(.got.plt) == 0x18, \"Unexpected GOT/PLT entries detected!\")\n\
         . = ALIGN(0x00010000);\n _etext = .;\n\
         . = ALIGN((1 << 12));\n .rodata : AT(ADDR(.rodata) - 0) { __start_rodata = .; *(.rodata) *(.rodata.*) }\n\
         . = ALIGN((1 << 12));\n .data : { *(.data) }\n _end = .;\n}\n",
    )
    .unwrap();
    let args = ["-T", "vmlinux.lds", object.to_str().unwrap()];
    let (lld, bald) = link_both(&t, &args, "vmlinux");
    assert_eq!(symbol_section(&lld, "_etext"), ".text", "LLD defines _etext in .text");
    assert_eq!(
        symbol_section(&bald, "_etext"),
        symbol_section(&lld, "_etext"),
        "bald defines _etext (after the dropped `.got.plt`) in the following section"
    );
}

/// Severity: crash. Input: real-script:GNU ld's x86-64 default script (`ld --verbose`) with -mcmodel=medium large data.
/// LLD 23 sizes `SIZEOF_HEADERS` for the program headers it really writes
/// and keeps `.bss .lbss` and the page-aligned `.ldata` that follows them
/// (`ALIGN(CONSTANT (MAXPAGESIZE)) + (. & (CONSTANT (MAXPAGESIZE) - 1))`,
/// with no `.lrodata` input in between) in one read-write PT_LOAD. bald
/// splits them into two PT_LOADs but reserves header space for one fewer
/// program header: here it stops with "internal error: planned and
/// emitted real program-header counts differ". With a gcc-built glibc
/// program and the full default script it does not even notice, and
/// writes 16 program headers into room for 15: the table runs over
/// `.interp`, `PT_INTERP` names an empty interpreter and the kernel
/// refuses to run the program ("required file not found"). The same
/// happens for any NOBITS section followed by a page-aligned PROGBITS one
/// (a `(NOLOAD)` section, or `.bss` then `. = ALIGN(0x1000); .stack :
/// { . += 0x4000; }`) when the script starts at `SIZEOF_HEADERS`.
#[test]
fn lld_sizeof_headers_counts_load_after_nobits() {
    if !available("clang") {
        eprintln!("skipping: clang is missing");
        return;
    }
    let t = TestDir::new();
    let object = clang_object(
        &t.path("t.s"),
        ".text\n.globl _start\n_start:\n  movabs $big_table, %rax\n  movzbl (%rax), %edi\n  movabs $big_bss, %rax\n\
         add (%rax), %edi\n  mov $60, %eax\n  syscall\n.data\n.quad 1\n.bss\n.zero 8\n\
         .section .ldata,\"awl\"\n.globl big_table\nbig_table: .byte 7\n.zero 4095\n\
         .section .lbss,\"awl\",@nobits\n.globl big_bss\nbig_bss: .zero 4096\n",
        &["--target=x86_64-linux-gnu"],
    );
    std::fs::write(
        t.path("default.x"),
        "ENTRY(_start)\nSECTIONS\n{\n\
         PROVIDE (__executable_start = SEGMENT_START(\"text-segment\", 0x400000)); \
         . = SEGMENT_START(\"text-segment\", 0x400000) + SIZEOF_HEADERS;\n\
         .text           : { *(.text .text.*) }\n\
         .rodata         : { *(.rodata .rodata.*) }\n\
         . = DATA_SEGMENT_ALIGN (CONSTANT (MAXPAGESIZE), CONSTANT (COMMONPAGESIZE));\n\
         .data           : { *(.data .data.*) }\n\
         _edata = .; PROVIDE (edata = .);\n\
         . = ALIGN(. != 0 ? 64 / 8 : 1);\n\
         __bss_start = .;\n\
         .bss            : { *(.bss .bss.*) *(COMMON) . = ALIGN(. != 0 ? 64 / 8 : 1); }\n\
         .lbss   : { *(.dynlbss) *(.lbss .lbss.* .gnu.linkonce.lb.*) *(LARGE_COMMON) }\n\
         . = ALIGN(64 / 8);\n\
         . = SEGMENT_START(\"ldata-segment\", .);\n\
         .lrodata   ALIGN(CONSTANT (MAXPAGESIZE)) + (. & (CONSTANT (MAXPAGESIZE) - 1)) : \
         { *(.lrodata .lrodata.* .gnu.linkonce.lr.*) }\n\
         .ldata   ALIGN(CONSTANT (MAXPAGESIZE)) + (. & (CONSTANT (MAXPAGESIZE) - 1)) : \
         { *(.ldata .ldata.* .gnu.linkonce.l.*) . = ALIGN(. != 0 ? 64 / 8 : 1); }\n\
         . = ALIGN(64 / 8);\n\
         _end = .; PROVIDE (end = .);\n\
         . = DATA_SEGMENT_END (.);\n}\n",
    )
    .unwrap();
    let args = ["-T", "default.x", object.to_str().unwrap()];
    let lld = link(&t, true, &args, "a.lld");
    let status = Command::new(&lld).status().unwrap();
    assert_eq!(status.code(), Some(7), "the LLD-linked program reads its large data");
    let ld_lld = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &ld_lld).unwrap();
    let output = Command::new(&ld_lld)
        .env("BALD_CACHE", "0")
        .arg("--no-fork")
        .current_dir(t.path(""))
        .args(args)
        .arg("-o")
        .arg(t.path("a.bald"))
        .output()
        .unwrap();
    assert!(output.status.success(), "bald refuses the link: {}", String::from_utf8_lossy(&output.stderr));
    let status = Command::new(t.path("a.bald")).status().unwrap();
    assert_eq!(status.code(), Some(7), "bald's program does not run like LLD's");
}
