//! Round-8 audit: linker scripts run as ld.lld, compared with LLD 23.
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_base::elf_tools::{available, clang_object, readelf_stdout};
use bald_test_support_lld::{Flavor, reference_lld};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Link with bald run as ld.lld (`lld == false`) or the reference LLD, in
/// `t`'s directory so scripts can `INCLUDE` their neighbours.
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

fn hex(s: &str) -> u64 {
    u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap()
}

/// A symbol's value from the static symbol table.
fn symbol(image: &Path, name: &str) -> u64 {
    readelf_stdout(&["-sW"], image)
        .lines()
        .find_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            (f.len() >= 8 && f[7] == name).then(|| hex(f[1]))
        })
        .unwrap_or_else(|| panic!("{} has no symbol {name}", image.display()))
}

/// The PT_GNU_RELRO's virtual address range, if any.
fn relro(image: &Path) -> Option<(u64, u64)> {
    readelf_stdout(&["-lW"], image).lines().find_map(|line| {
        let f: Vec<&str> = line.split_whitespace().collect();
        (f.first() == Some(&"GNU_RELRO")).then(|| (hex(f[2]), hex(f[2]) + hex(f[5])))
    })
}

/// Severity: wrong-output. Input: real-script:FreeBSD sys/conf/ldscript.amd64.
/// LLD 23 makes every output section a script names between
/// `DATA_SEGMENT_ALIGN` and `DATA_SEGMENT_RELRO_END` RELRO (its parser
/// marks them), as GNU ld does: FreeBSD's kernel script (linked by ld.lld by
/// default) has `.data.read_frequently`/`.data.read_mostly` there, and
/// GNU-derived scripts often add custom "read-only after relocation" data
/// sections there. bald run as ld.lld judges RELRO by section name alone,
/// so such a section is left out of the PT_GNU_RELRO (and in this script
/// the PT_GNU_RELRO shrinks to `.data.rel.ro`): the loader leaves it
/// writable and the segments differ from lld's.
#[test]
fn lld_sections_between_data_segment_align_and_relro_end_are_relro() {
    if !available("clang") {
        eprintln!("skipping: clang is missing");
        return;
    }
    let t = TestDir::new();
    let object = clang_object(
        &t.path("r.s"),
        ".globl _start\n.text\n_start: ret\n.section .data.read_mostly,\"aw\"\n.globl mostly\nmostly: .quad 1\n\
         .section .data.rel.ro,\"aw\"\n.quad 2\n.data\n.quad 3\n",
        &["--target=x86_64-linux-gnu"],
    );
    std::fs::write(
        t.path("r.lds"),
        "SECTIONS {\n  . = 0x400000 + SIZEOF_HEADERS;\n  .text : { *(.text) }\n\
         . = DATA_SEGMENT_ALIGN (CONSTANT (MAXPAGESIZE), CONSTANT (COMMONPAGESIZE));\n\
         .data.read_mostly : { *(.data.read_mostly) }\n  .data.rel.ro : { *(.data.rel.ro) }\n\
         . = DATA_SEGMENT_RELRO_END (0, .);\n  .data : { *(.data) }\n  . = DATA_SEGMENT_END (.);\n}\n",
    )
    .unwrap();
    let args = ["-Tr.lds", object.to_str().unwrap()];
    let (lld, bald) = link_both(&t, &args, "image");
    let mostly = symbol(&lld, "mostly");
    let expected = relro(&lld).expect("lld writes a PT_GNU_RELRO");
    assert!(expected.0 <= mostly && mostly < expected.1, "lld's RELRO {expected:x?} covers .data.read_mostly");
    let got = relro(&bald).expect("bald writes a PT_GNU_RELRO");
    let mostly = symbol(&bald, "mostly");
    assert!(
        got.0 <= mostly && mostly < got.1,
        "bald's PT_GNU_RELRO {got:x?} leaves .data.read_mostly ({mostly:#x}) writable; lld's is {expected:x?}"
    );
}

/// Severity: wrong-output. Input: real-script:cortex-m-rt link.x with a memory.x `INSERT AFTER .uninit` fragment.
/// LLD 23 (and GNU ld) give each input section to the first matching
/// description in the order the scripts were read; INSERT moves output
/// sections only afterwards. cortex-m-rt's link.x `INCLUDE`s memory.x
/// first, so a memory.x section inserted after `.uninit` that takes
/// `.uninit.sram2.*` (an SRAM2 DMA buffer) gets it ahead of link.x's
/// `*(.uninit .uninit.*)`. bald matches in the post-INSERT order, so
/// link.x's `.uninit` takes the buffer: it lands in main RAM, `.sram2` is
/// empty, and DMA from a RAM bank the peripheral cannot reach fails.
#[test]
fn lld_insert_sections_match_inputs_in_script_order() {
    if !available("clang") {
        eprintln!("skipping: clang is missing");
        return;
    }
    let t = TestDir::new();
    let object = clang_object(
        &t.path("m.c"),
        "__attribute__((section(\".uninit.sram2.DMA_BUF\"))) char dma_buf[256];\n\
         __attribute__((section(\".uninit.LOG\"))) char log_buf[64];\n\
         void Reset(void) { dma_buf[0] = 1; log_buf[0] = 2; for (;;); }\n",
        &["--target=thumbv7em-none-eabi", "-O2"],
    );
    std::fs::write(
        t.path("memory.x"),
        "MEMORY\n{\n  FLASH : ORIGIN = 0x08000000, LENGTH = 256K\n  RAM : ORIGIN = 0x20000000, LENGTH = 64K\n\
         SRAM2 : ORIGIN = 0x10000000, LENGTH = 16K\n}\nSECTIONS\n{\n  .sram2 (NOLOAD) : ALIGN(4)\n  {\n\
         *(.uninit.sram2 .uninit.sram2.*);\n    . = ALIGN(4);\n  } > SRAM2\n} INSERT AFTER .uninit;\n",
    )
    .unwrap();
    std::fs::write(
        t.path("link.x"),
        "INCLUDE memory.x\nENTRY(Reset);\nSECTIONS\n{\n  .text : { *(.text .text.*); } > FLASH\n\
         .data : ALIGN(4) { *(.data .data.*); . = ALIGN(4); } > RAM AT>FLASH\n\
         .bss (NOLOAD) : ALIGN(4) { *(.bss .bss.*); *(COMMON); . = ALIGN(4); } > RAM\n\
         .uninit (NOLOAD) : ALIGN(4) { . = ALIGN(4); __suninit = .; *(.uninit .uninit.*); . = ALIGN(4); \
         __euninit = .; } > RAM\n}\n",
    )
    .unwrap();
    let args = ["-Tlink.x", object.to_str().unwrap()];
    let (lld, bald) = link_both(&t, &args, "image");
    assert_eq!(symbol(&lld, "dma_buf"), 0x1000_0000, "lld places the buffer in SRAM2");
    assert_eq!(
        symbol(&bald, "dma_buf"),
        symbol(&lld, "dma_buf"),
        "bald gave `.uninit.sram2.DMA_BUF` to link.x's `.uninit` instead of memory.x's earlier `.sram2`"
    );
}

/// Severity: rejection. Input: compiler-generated.
/// LLD 23 creates `.got.plt` only for PLT entries (or a reference to
/// `_GLOBAL_OFFSET_TABLE_`); a GOT entry alone — here a weak undefined
/// hook that clang's default `-fPIE` code tests through the GOT — makes
/// `.got` and nothing else. bald run as ld.lld reserves GNU ld's three-word
/// `.got.plt` whenever a script link has any GOT entry, so a script that
/// names `.got` but not `.got.plt` gets a spurious orphan: an extra
/// writable PT_LOAD, and under `--orphan-handling=error` (as kernels and
/// firmware use) the link is refused, which lld accepts.
#[test]
fn lld_script_got_entry_alone_makes_no_got_plt() {
    if !available("clang") {
        eprintln!("skipping: clang is missing");
        return;
    }
    let t = TestDir::new();
    let object = clang_object(
        &t.path("w.c"),
        "extern void optional_hook(void) __attribute__((weak));\n\
         void _start(void) { if (optional_hook) optional_hook(); for (;;); }\n",
        &["--target=x86_64-linux-gnu", "-O2", "-fPIE"],
    );
    std::fs::write(
        t.path("w.lds"),
        "SECTIONS {\n  . = 0x200000;\n  .text : { *(.text*) }\n  .got : { *(.got) }\n  .data : { *(.data*) }\n\
         .bss : { *(.bss*) }\n  /DISCARD/ : { *(.eh_frame) *(.comment) *(.note*) }\n\
         .symtab 0 : { *(.symtab) }\n  .strtab 0 : { *(.strtab) }\n  .shstrtab 0 : { *(.shstrtab) }\n}\n",
    )
    .unwrap();
    let args = ["-Tw.lds", "--orphan-handling=error", object.to_str().unwrap()];
    let lld = link(&t, true, &args, "image.lld");
    assert!(!readelf_stdout(&["-SW"], &lld).contains(".got.plt"), "lld makes no .got.plt");
    link(&t, false, &args, "image.bald");
}

/// Section headers: name to (address, size).
fn section(image: &Path, name: &str) -> Option<(u64, u64)> {
    readelf_stdout(&["-SW"], image).lines().find_map(|line| {
        let rest = line.trim_start().strip_prefix('[')?.split_once(']')?.1;
        let f: Vec<&str> = rest.split_whitespace().collect();
        (f.first() == Some(&name)).then(|| (hex(f[2]), hex(f[4])))
    })
}

/// Severity: wrong-output. Input: compiler-generated with a GNU `ld --verbose`-style script.
/// With every input marked IBT (Ubuntu's GCC defaults to
/// `-fcf-protection`), LLD 23 splits the PLT into `.plt` and `.plt.sec` and
/// puts each where the script's `.plt : { *(.plt) }` and
/// `.plt.sec : { *(.plt.sec) }` descriptions are — GNU ld's default script
/// names both ahead of `.text`, then sets `etext` after `.fini`. bald (as
/// ld.lld, and as ld too) ignores the script's `.plt.sec` description and
/// places the section like an orphan, after the last code section and past
/// the script's `etext = .;`: the PLT stubs end up outside
/// `[__executable_start, etext)` (the range gprof's `gcrt1.o` profiles),
/// and here in an extra R+E PT_LOAD.
#[test]
fn lld_script_places_ibt_plt_sec_where_the_script_names_it() {
    if !available("clang") {
        eprintln!("skipping: clang is missing");
        return;
    }
    let t = TestDir::new();
    let object = clang_object(
        &t.path("ibt.c"),
        "extern int ext_fn(int); extern int ext2(int);\nint f(int x) { return ext_fn(x) + ext2(x); }\n",
        &["--target=x86_64-linux-gnu", "-O2", "-fPIC", "-fcf-protection=full"],
    );
    std::fs::write(
        t.path("ibt.lds"),
        "SECTIONS {\n  .init : { KEEP (*(SORT_NONE(.init))) }\n  .plt : { *(.plt) *(.iplt) }\n\
         .plt.got : { *(.plt.got) }\n  .plt.sec : { *(.plt.sec) }\n  .text : { *(.text .text.*) }\n\
         .fini : { KEEP (*(SORT_NONE(.fini))) }\n  etext = .;\n  .data : { *(.data .data.*) }\n}\n",
    )
    .unwrap();
    let args = ["-shared", "-Tibt.lds", object.to_str().unwrap()];
    let (lld, bald) = link_both(&t, &args, "lib");
    let (plt_sec, _) = section(&lld, ".plt.sec").expect("lld splits the IBT PLT");
    let (text, _) = section(&lld, ".text").unwrap();
    assert!(plt_sec < text && plt_sec < symbol(&lld, "etext"), "lld puts .plt.sec ahead of .text");
    let (plt_sec, size) = section(&bald, ".plt.sec").expect("bald splits the IBT PLT");
    let (text, _) = section(&bald, ".text").unwrap();
    let etext = symbol(&bald, "etext");
    assert!(
        plt_sec < text && plt_sec + size <= etext,
        "bald put .plt.sec at {plt_sec:#x} (.text {text:#x}, etext {etext:#x}), not where the script names it"
    );
}
