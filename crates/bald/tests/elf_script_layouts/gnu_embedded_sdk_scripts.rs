#![cfg(target_os = "linux")]
//! Round-20 audit of embedded and bare-metal linker scripts (STM32CubeMX,
//! cortex-m-rt, Pico SDK, U-Boot, OpenSBI and TF-A style layouts) in the GNU
//! and ld.lld personalities. Expected behaviour is GNU ld's (2.44, or 2.42
//! for 32-bit ARM) or LLD 23's for the ld.lld personality.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

/// A directory holding bald under `name` (personality by program name).
fn bald_as(t: &TestDir, name: &str) -> PathBuf {
    let dir = t.path("bald-bin");
    std::fs::create_dir_all(&dir).unwrap();
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).expect("symlink bald");
    }
    link
}

fn write(t: &TestDir, name: &str, text: &str) -> PathBuf {
    let path = t.path(name);
    std::fs::write(&path, text).unwrap();
    path
}

/// Compile (or assemble) `source` with clang for `target`.
fn clang(t: &TestDir, target: &str, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let src = write(t, name, source);
    let obj = t.path(&format!("{name}.o"));
    let out = Command::new("clang")
        .arg(format!("--target={target}"))
        .args(["-ffreestanding", "-nostdlib", "-O1", "-c"])
        .args(flags)
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .output()
        .expect("run clang");
    assert!(out.status.success(), "clang {name}: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

fn link(t: &TestDir, linker: &Path, args: &[&str]) -> Output {
    Command::new(linker).env("BALD_CACHE", "0").current_dir(t.path("")).args(args).output().expect("run bald")
}

fn link_ok(t: &TestDir, linker: &Path, args: &[&str]) {
    let out = link(t, linker, args);
    assert!(out.status.success(), "bald {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

fn readelf(args: &[&str], image: &Path) -> String {
    let out = Command::new("readelf").args(args).arg(image).output().expect("run readelf");
    assert!(out.status.success(), "readelf: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// `(flags, type)` of the section `name` in `readelf -SW` output.
fn section(image: &Path, name: &str) -> (String, String) {
    let text = readelf(&["-SW"], image);
    let line = text
        .lines()
        .find(|line| line.split_whitespace().any(|field| field == name))
        .unwrap_or_else(|| panic!("no {name} in\n{text}"));
    // `[Nr] Name Type Addr Off Size ES Flg Lk Inf Al`, with `[ N]` split.
    let after = &line[line.find(']').unwrap() + 1..];
    let fields: Vec<&str> = after.split_whitespace().collect();
    let flags = if fields.len() == 10 { fields[6].to_string() } else { String::new() };
    (flags, fields[1].to_string())
}

/// `(vaddr, paddr, flags)` of every PT_LOAD.
fn loads(image: &Path) -> Vec<(u64, u64, String)> {
    let text = readelf(&["-lW"], image);
    let hex = |field: &str| u64::from_str_radix(field.trim_start_matches("0x"), 16).unwrap();
    text.lines()
        .filter(|line| line.trim_start().starts_with("LOAD"))
        .map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let flags = fields[6..fields.len() - 1].concat();
            (hex(fields[2]), hex(fields[3]), flags)
        })
        .collect()
}

/// STM32CubeMX's generated `STM32xxxx_FLASH.ld`, trimmed to the RAM part.
const CUBEMX_SCRIPT: &str = "MEMORY
{
  RAM    (xrw)    : ORIGIN = 0x20000000,   LENGTH = 20K
  FLASH    (rx)    : ORIGIN = 0x8000000,   LENGTH = 64K
}
ENTRY(Reset_Handler)
_estack = ORIGIN(RAM) + LENGTH(RAM);
_Min_Heap_Size = 0x200;
_Min_Stack_Size = 0x400;
SECTIONS
{
  .text : { . = ALIGN(4); *(.text) *(.text*) . = ALIGN(4); _etext = .; } >FLASH
  .rodata : { . = ALIGN(4); *(.rodata) *(.rodata*) . = ALIGN(4); } >FLASH
  _sidata = LOADADDR(.data);
  .data : { . = ALIGN(4); _sdata = .; *(.data) *(.data*) . = ALIGN(4); _edata = .; } >RAM AT> FLASH
  . = ALIGN(4);
  .bss :
  {
    _sbss = .;
    __bss_start__ = _sbss;
    *(.bss)
    *(.bss*)
    *(COMMON)
    . = ALIGN(4);
    _ebss = .;
    __bss_end__ = _ebss;
  } >RAM
  ._user_heap_stack :
  {
    . = ALIGN(8);
    PROVIDE ( end = . );
    PROVIDE ( _end = . );
    . = . + _Min_Heap_Size;
    . = . + _Min_Stack_Size;
    . = ALIGN(8);
  } >RAM
}
";

/// Severity: runtime. Input: real-script:STM32CubeMX `STM32xxxx_FLASH.ld`
/// (compiler-generated Cortex-M object without zero-initialised data).
///
/// LLD's `*(.bss)` also matches its own (empty) copy-relocation `.bss`
/// synthetic section, so the script's `.bss` counts as a section with
/// inputs, and the inputless `._user_heap_stack` after it inherits its
/// `SHF_WRITE|SHF_ALLOC` (`adjustOutputSections`): LLD 23 makes the heap
/// and stack reservation PROGBITS "WA" in an RW PT_LOAD. bald takes the
/// flags of the last section with ordinary inputs (`.rodata`), so the heap
/// and stack become read-only "A" in an R PT_LOAD. A firmware that does not
/// happen to have any `.bss`/`.data` (all state on the stack or heap) gets
/// a read-only RAM segment: run as an ELF (qemu-user, simulators, loaders
/// honouring p_flags) its first heap write (newlib's `_sbrk` from `end`)
/// faults; LLD's image works.
#[test]
fn lld_heap_after_a_bss_holding_only_the_linker_bss_stays_writable() {
    if !have("clang") || !have("readelf") {
        eprintln!("skipping: clang or readelf is missing");
        return;
    }
    let t = TestDir::new();
    let object = clang(
        &t,
        "thumbv7m-none-eabi",
        "app.c",
        "extern char end[];\nstatic const char digits[] = \"0123456789\";\n\
         void Reset_Handler(void){ char *buf = end; for (int i = 0; i < 10; i++) buf[i] = digits[i]; for(;;); }\n",
        &[],
    );
    write(&t, "flash.ld", CUBEMX_SCRIPT);
    let ld = bald_as(&t, "ld.lld");
    link_ok(&t, &ld, &["-T", "flash.ld", object.to_str().unwrap(), "-o", "app.elf"]);
    let image = t.path("app.elf");
    // LLD 23: `.bss` NOBITS WA, `._user_heap_stack` PROGBITS WA in an RW LOAD.
    assert_eq!(section(&image, ".bss"), ("WA".to_string(), "NOBITS".to_string()));
    assert_eq!(section(&image, "._user_heap_stack"), ("WA".to_string(), "PROGBITS".to_string()));
    let ram = loads(&image).into_iter().filter(|load| load.0 >= 0x2000_0000).collect::<Vec<_>>();
    assert!(!ram.is_empty() && ram.iter().all(|load| load.2 == "RW"), "RAM loads must be RW: {ram:x?}");
}

/// Severity: wrong-output. Input: real-script:STM32CubeMX `STM32xxxx_FLASH.ld`
/// (compiler-generated Cortex-M object with `.data` but no `.bss`).
///
/// LLD's `assignOffsets` keeps the previous LMA offset for a section
/// without `AT`/`AT>` only while it stays in the same memory region and the
/// previous section had no LMA region; after `.data >RAM AT> FLASH` the
/// next RAM section (here the empty `.bss`, kept for its symbols) resets it
/// to zero, so the PROGBITS `._user_heap_stack` that follows loads at its
/// VMA (LLD 23: its PT_LOAD has p_paddr 0x20000004 = p_vaddr). bald lets
/// the empty `.bss` pass `.data`'s FLASH offset on, so the heap/stack
/// segment gets p_paddr 0x0800002c in FLASH: a programmer flashing the
/// ELF by physical address writes 0x600 bytes of zeros into flash after the
/// `.data` image, and `objcopy -O binary` puts them into the ROM image.
/// Without the empty `.bss` (or with a non-empty one) bald matches LLD.
#[test]
fn lld_section_after_an_empty_bss_loads_at_its_vma_not_the_data_lma() {
    if !have("clang") || !have("readelf") {
        eprintln!("skipping: clang or readelf is missing");
        return;
    }
    let t = TestDir::new();
    let object = clang(
        &t,
        "thumbv7m-none-eabi",
        "data.c",
        "int counter = 5;\nconst int ro = 7;\nint main(void){ return counter + ro; }\n\
         void Reset_Handler(void){ main(); for(;;); }\n",
        &[],
    );
    write(&t, "flash.ld", CUBEMX_SCRIPT);
    let ld = bald_as(&t, "ld.lld");
    link_ok(&t, &ld, &["-T", "flash.ld", object.to_str().unwrap(), "-o", "data.elf"]);
    let image = t.path("data.elf");
    let all = loads(&image);
    // `.data`'s copy stays in FLASH; the heap/stack segment loads at its VMA.
    let data = all.iter().find(|load| load.0 == 0x2000_0000).unwrap_or_else(|| panic!("{all:x?}"));
    assert!((0x0800_0000..0x0801_0000).contains(&data.1), "{all:x?}");
    let heap = all.iter().find(|load| load.0 > 0x2000_0000).unwrap_or_else(|| panic!("{all:x?}"));
    assert_eq!(heap.1, heap.0, "heap/stack PT_LOAD p_paddr: {all:x?}");
}

/// Severity: crash. Input: realistic-asm (an overlay layout in the style of
/// the GNU ld manual's `OVERLAY ... : AT (...)` example, started at
/// `. = BASE + SIZEOF_HEADERS`, assembled by clang's integrated assembler).
///
/// LLD 23 links it: the headers get their own R PT_LOAD below `.text`, and
/// each overlay member its own R E PT_LOAD (PHDR, four LOADs, GNU_STACK).
/// Run as `ld.lld`, bald aborts with "internal error: planned and emitted
/// real program-header counts differ" whenever no other allocated section
/// follows the overlay; an object from GNU as (which always carries empty
/// `.data`/`.bss` that become orphans) hides it. The same happens with
/// AArch64/ARM objects at their default 64 KiB page size (`.text 0x1000`,
/// or any `.ARM.exidx` output section with Cortex-M overlays), and without
/// `AT`. GNU mode links.
#[test]
fn lld_overlay_after_text_at_sizeof_headers_links() {
    if !have("clang") {
        eprintln!("skipping: clang is missing");
        return;
    }
    let t = TestDir::new();
    let object = clang(
        &t,
        "x86_64-unknown-linux-gnu",
        "ovl.s",
        ".text\n.globl _start\n_start: call f1\n jmp .\n\
         .section .ov1,\"ax\"\n.globl f1\nf1: ret\n\
         .section .ov2,\"ax\"\n.globl f2\nf2: nop\n ret\n",
        &[],
    );
    write(
        &t,
        "ovl.ld",
        "SECTIONS {\n  . = 0x400000 + SIZEOF_HEADERS;\n  .text : { *(.text) }\n\
         OVERLAY 0x800000 : AT (0x900000)\n  {\n    .ov1 { *(.ov1) }\n    .ov2 { *(.ov2) }\n  }\n}\n",
    );
    let ld = bald_as(&t, "ld.lld");
    link_ok(&t, &ld, &["-T", "ovl.ld", object.to_str().unwrap(), "-o", "ovl.elf"]);
    let all = loads(&t.path("ovl.elf"));
    let members: Vec<_> = all.iter().filter(|load| load.0 == 0x80_0000).map(|load| load.1).collect();
    assert_eq!(members, [0x90_0000, 0x90_0001], "{all:x?}");
}

/// Severity: rejection. Input: real-script:cortex-m-rt style `link.x` with
/// a `memory.x` that `PROVIDE`s its own `_stack_start` (INCLUDEd first).
///
/// GNU ld evaluates `PROVIDE(sym = expr)` in statement order and only when
/// `sym` is referenced and still undefined; the first `PROVIDE` of
/// `_stack_start` (from memory.x) defines it, so `link.x`'s later
/// `PROVIDE(_stack_start = _ram_end)` is skipped, its expression is never
/// evaluated and `_ram_end` stays unreferenced (and unprovided). GNU ld
/// 2.44 links with `_stack_start` = 0x10002000 (as does LLD 23 and bald's
/// ld.lld mode). bald's GNU mode refuses the link: "undefined or cyclic
/// linker alias `_ram_end`". With a plain assignment in memory.x, or a
/// skipped PROVIDE whose operand is not itself a PROVIDE, bald links.
#[test]
fn gnu_skipped_provide_does_not_need_its_provided_operand() {
    if !have("as") || !have("nm") {
        eprintln!("skipping: as or nm is missing");
        return;
    }
    let t = TestDir::new();
    let src = write(&t, "rt.s", ".globl _start\n.text\n_start: ret\n.data\n.quad _stack_start\n");
    let out = Command::new("as").arg(&src).arg("-o").arg(t.path("rt.o")).output().expect("run as");
    assert!(out.status.success(), "as: {}", String::from_utf8_lossy(&out.stderr));
    write(
        &t,
        "memory.x",
        "MEMORY\n{\n  FLASH : ORIGIN = 0x08000000, LENGTH = 256K\n  RAM : ORIGIN = 0x20000000, LENGTH = 64K\n\
         \x20 CCRAM : ORIGIN = 0x10000000, LENGTH = 8K\n}\n\
         PROVIDE(_stack_start = ORIGIN(CCRAM) + LENGTH(CCRAM));\n",
    );
    write(
        &t,
        "link.x",
        "INCLUDE memory.x\nSECTIONS\n{\n  PROVIDE(_ram_start = ORIGIN(RAM));\n\
         \x20 PROVIDE(_ram_end = ORIGIN(RAM) + LENGTH(RAM));\n  PROVIDE(_stack_start = _ram_end);\n\
         \x20 .text : { *(.text*) } > FLASH\n  .data : { *(.data*) } > RAM AT > FLASH\n}\n",
    );
    let ld = bald_as(&t, "ld");
    link_ok(&t, &ld, &["rt.o", "-T", "link.x", "-o", "rt.elf"]);
    let nm = Command::new("nm").arg(t.path("rt.elf")).output().expect("run nm");
    let text = String::from_utf8_lossy(&nm.stdout);
    let value = text
        .lines()
        .find_map(|line| {
            line.strip_suffix(" _stack_start").map(|rest| rest.split_whitespace().next().unwrap().to_string())
        })
        .unwrap_or_else(|| panic!("no _stack_start in\n{text}"));
    assert_eq!(u64::from_str_radix(&value, 16).unwrap(), 0x1000_2000);
}
