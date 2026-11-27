#![cfg(target_os = "linux")]
use bald_test_support_base::bald_as;
use std::path::{Path, PathBuf};
use std::process::Command;

use bald_test_support_base::elf_core::TestDir;
use bald_test_support_lld::{Flavor, reference_lld_path};

/// Compile `source` with clang for `target`, or `None` (after saying why)
/// when clang cannot build for it.
fn clang(t: &TestDir, target: &str, name: &str, source: &str, flags: &[&str]) -> Option<PathBuf> {
    let src = t.path(name);
    std::fs::write(&src, source).expect("write source");
    let object = src.with_extension("o");
    let out = Command::new("clang")
        .arg(format!("--target={target}"))
        .args(flags)
        .arg("-c")
        .arg(&src)
        .arg("-o")
        .arg(&object)
        .output();
    match out {
        Ok(out) if out.status.success() => Some(object),
        Ok(out) => {
            eprintln!("skipping: clang cannot build for {target}: {}", String::from_utf8_lossy(&out.stderr));
            None
        }
        Err(error) => {
            eprintln!("skipping: clang is not available: {error}");
            None
        }
    }
}

/// Link with `linker` (bald through an `ld.lld` link, or the reference).
fn link(linker: &Path, dir: &Path, args: &[&str], what: &str) {
    let out = Command::new(linker).env("BALD_CACHE", "0").current_dir(dir).args(args).output().expect(what);
    assert!(out.status.success(), "{what} failed: {}", String::from_utf8_lossy(&out.stderr));
}

/// `(sh_addr, sh_size)` of the section called `name` in an ELF32
/// little-endian file.
fn elf32_section(file: &Path, name: &str) -> Option<(u32, u32)> {
    let bytes = std::fs::read(file).expect("read output");
    let word = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
    let half = |at: usize| u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap()) as usize;
    let (shoff, shentsize, shnum, shstrndx) = (word(32) as usize, half(46), half(48), half(50));
    let header = |index: usize| shoff + index * shentsize;
    let strings = word(header(shstrndx) + 16) as usize;
    (0..shnum).find_map(|index| {
        let at = header(index);
        let start = strings + word(at) as usize;
        let end = start + bytes[start..].iter().position(|&b| b == 0)?;
        (&bytes[start..end] == name.as_bytes()).then(|| (word(at + 12), word(at + 20)))
    })
}

/// LLD 23 removes an output description that matched no input and assigns
/// nothing (`.ramfunc : { *(.ramfunc*) } > RAM AT> FLASH` in a program with no
/// RAM functions) before it places orphans, so a read-only orphan such as a
/// firmware-version record (`.fw_version`) follows `.rodata` and continues its
/// region: it lands in FLASH, after the lookup tables. The constant is then not
/// in the flash image at all (and an `objcopy -O binary` image would span both
/// memories): on a device it reads whatever is in RAM at reset. GNU mode places
/// it in FLASH, as GNU ld does.
#[test]
fn lld_orphan_after_rodata_does_not_take_a_dropped_empty_sections_region() {
    let t = TestDir::new();
    let source = "__attribute__((section(\".fw_version\"), used)) const char fw_version[16] = \"v1.2.3\";\n\
        __attribute__((section(\".isr_vector\"), used)) const unsigned vectors[2] = {0x20020000, 0};\n\
        extern unsigned _sidata[], _sdata[], _edata[];\n\
        static const unsigned char crc_table[8] = {0x00, 0x07, 0x0e, 0x09, 0x1c, 0x1b, 0x12, 0x15};\n\
        volatile int ticks = 1;\n\
        void Reset_Handler(void) {\n\
          for (unsigned *s = _sidata, *d = _sdata; d < _edata;) *d++ = *s++;\n\
          ticks += fw_version[1] + crc_table[ticks & 7];\n\
          for (;;);\n\
        }\n";
    let flags = ["-O2", "-ffreestanding", "-fno-builtin", "-fno-unwind-tables", "-fno-asynchronous-unwind-tables"];
    let Some(object) = clang(&t, "thumbv7em-none-eabi", "fw.c", source, &flags) else {
        return;
    };
    let script = "MEMORY\n{\n  FLASH (rx) : ORIGIN = 0x08000000, LENGTH = 512K\n  \
        RAM (rwx) : ORIGIN = 0x20000000, LENGTH = 128K\n}\nENTRY(Reset_Handler)\nSECTIONS\n{\n  \
        .isr_vector : { KEEP(*(.isr_vector)) } > FLASH\n  .text : { *(.text*) } > FLASH\n  \
        .rodata : { *(.rodata*) } > FLASH\n  .ramfunc : { *(.ramfunc*) } > RAM AT> FLASH\n  \
        .data : { _sdata = .; *(.data*) _edata = .; } > RAM AT> FLASH\n  _sidata = LOADADDR(.data);\n  \
        .bss : { _sbss = .; *(.bss*) *(COMMON) _ebss = .; } > RAM\n}\n";
    std::fs::write(t.path("fw.ld"), script).expect("write script");
    let object = object.to_str().unwrap();
    let args = |out: &'static str| ["-T", "fw.ld", object, "-o", out];
    link(&reference_lld_path(Flavor::LdLld), t.dir.path(), &args("fw.lld"), "reference ld.lld");
    link(&bald_as(t.dir.path(), "ld.lld"), t.dir.path(), &args("fw.bald"), "bald as ld.lld");

    let reference = elf32_section(&t.path("fw.lld"), ".fw_version").expect("LLD output has .fw_version");
    let rodata = elf32_section(&t.path("fw.lld"), ".rodata").expect("LLD output has .rodata");
    // LLD 23: right after `.rodata`, in FLASH.
    assert_eq!(reference.0, rodata.0 + rodata.1, "reference placement changed");
    let bald = elf32_section(&t.path("fw.bald"), ".fw_version").expect("bald output has .fw_version");
    assert_eq!(
        bald.0, reference.0,
        "the read-only orphan should follow .rodata in FLASH (LLD: {:#x}), not take the dropped .ramfunc's RAM region",
        reference.0
    );
}

/// `(p_paddr, p_filesz)` of each PT_LOAD in an ELF64 little-endian file.
fn elf64_loads(file: &Path) -> Vec<(u64, u64)> {
    let bytes = std::fs::read(file).expect("read output");
    let word = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    let half = |at: usize| u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap()) as usize;
    let (phoff, phentsize, phnum) = (word(32) as usize, half(54), half(56));
    (0..phnum)
        .map(|index| phoff + index * phentsize)
        .filter(|&at| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) == 1)
        .map(|at| (word(at + 24), word(at + 32)))
        .collect()
}

/// A flash section after `.data >RAM AT>FLASH` and on the code's page keeps
/// a LOAD of its own, as in LLD: joined to the code's, that LOAD's load
/// range would span `.data`'s image and give its bytes twice.
#[test]
fn a_later_flash_section_does_not_join_a_load_across_another_image() {
    let t = TestDir::new();
    let source = ".section .text,\"ax\"\n.globl _start\n_start: .fill 6,1,0xc3\n\
                  .section .data,\"aw\"\n.quad 1\n.section .ro_after,\"a\"\n.quad 3\n";
    let Some(object) = clang(&t, "x86_64-unknown-linux-gnu", "fw.s", source, &[]) else { return };
    std::fs::write(
        t.path("fw.ld"),
        "MEMORY { FLASH (rx) : ORIGIN = 0x08000000, LENGTH = 1M RAM (rwx) : ORIGIN = 0x20000000, LENGTH = 64K }\n\
         SECTIONS { .text : { *(.text) } >FLASH .data : { *(.data) } >RAM AT>FLASH .ro : { *(.ro_after) } >FLASH }\n",
    )
    .unwrap();
    let object = object.to_str().unwrap();
    let args = |out: &'static str| ["-T", "fw.ld", object, "-o", out];
    link(&reference_lld_path(Flavor::LdLld), t.dir.path(), &args("fw.lld"), "reference ld.lld");
    link(&bald_as(t.dir.path(), "ld.lld"), t.dir.path(), &args("fw.bald"), "bald as ld.lld");
    let loads = elf64_loads(&t.path("fw.bald"));
    for (i, &(start, size)) in loads.iter().enumerate() {
        for &(other, other_size) in &loads[i + 1..] {
            assert!(start + size <= other || other + other_size <= start, "LOADs overlap: {loads:x?}");
        }
    }
    assert_eq!(loads, elf64_loads(&t.path("fw.lld")));
}
