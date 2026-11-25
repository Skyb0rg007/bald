#![cfg(target_os = "linux")]
//! Round-21 audit of linker-script repairs and their neighbours (OVERLAY,
//! MEMORY regions, orphans) in the GNU and ld.lld personalities. Expected
//! behaviour is GNU ld 2.44's (or LLD 23's for the ld.lld personality).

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

fn link(t: &TestDir, linker: &Path, args: &[&str]) -> Output {
    Command::new(linker).env("BALD_CACHE", "0").current_dir(t.path("")).args(args).output().expect("run bald")
}

const OVERLAY_SCRIPT: &str = "MEMORY
{
  FLASH (rx)  : ORIGIN = 0x08000000, LENGTH = 256K
  RAM   (rwx) : ORIGIN = 0x20000000, LENGTH = 64K
  TCM   (rwx) : ORIGIN = @TCM@, LENGTH = 16K
}
ENTRY(_start)
SECTIONS
{
  .text : { *(.text .text.*) *(.rodata .rodata.*) } > FLASH
  OVERLAY : NOCROSSREFS
  {
    .ovl_a { *(.ovl_a.text) *(.ovl_a.data) }
    .ovl_b { *(.ovl_b.text) *(.ovl_b.data) }
  } > TCM AT> FLASH
  .data : { *(.data .data.*) } > RAM AT> FLASH
  .bss : { *(.bss .bss.*) *(COMMON) } > RAM
}
";

/// Severity: crash. Input: compiler-generated (gcc -O1 C with two overlay
/// modules, the first code-only, the second code plus data, and gcc's usual
/// `.eh_frame`) linked with a firmware-style script that runs an `OVERLAY
/// ... > TCM AT> FLASH` in tightly coupled memory and does not name
/// `.eh_frame` (the same happens with clang Cortex-M objects, whose
/// `.ARM.exidx` tables are the orphan).
///
/// GNU ld places the read-only orphan after the first overlay member (the
/// last read-only output so far) and gives it the next load address in
/// FLASH; GNU ld 2.44 links (x86-64, and likewise for aarch64/riscv64
/// objects and 32-bit ARM with 2.42). bald mis-spends a MEMORY cursor for the
/// orphan between overlay members: with the overlay's region below FLASH
/// (ITCM at 0) the debug build panics in `bald-layout-script-regions`
/// `spent` ("attempt to subtract with overflow": a cursor below its
/// region's origin; a release build reports a wrapped usage, e.g. under
/// `--print-memory-usage`), and with it above FLASH (DTCM/SRAM2 at
/// 0x30000000) bald refuses the link: "section `.ovl_b' will not fit in
/// region `FLASH'", "region `FLASH' overflowed by 670826520 bytes".
#[test]
fn orphan_between_overlay_members_does_not_corrupt_the_load_region() {
    if !have("gcc") {
        eprintln!("skipping: gcc is missing");
        return;
    }
    let t = TestDir::new();
    let src = write(
        &t,
        "fw.c",
        "__attribute__((section(\".ovl_b.data\"))) int gain_b = 5;\n\
         __attribute__((section(\".ovl_a.text\"))) int filter_a(int x) { return x * 3; }\n\
         __attribute__((section(\".ovl_b.text\"))) int filter_b(int x) { return x * gain_b; }\n\
         int counter = 1;\nint scratch;\nvoid _start(void) { scratch = counter; }\n",
    );
    let out = Command::new("gcc").args(["-O1", "-c"]).arg(&src).arg("-o").arg(t.path("fw.o")).output().expect("gcc");
    assert!(out.status.success(), "gcc: {}", String::from_utf8_lossy(&out.stderr));
    let ld = bald_as(&t, "ld");
    for (name, tcm) in [("itcm.ld", "0x00000000"), ("dtcm.ld", "0x30000000")] {
        write(&t, name, &OVERLAY_SCRIPT.replace("@TCM@", tcm));
        let out = link(&t, &ld, &["-T", name, "fw.o", "-o", "fw.elf"]);
        assert!(
            out.status.success(),
            "GNU ld 2.44 links the overlay with TCM at {tcm}; bald: {}",
            String::from_utf8_lossy(&out.stderr).lines().take(3).collect::<Vec<_>>().join("\n")
        );
    }
}

fn nm_values(image: &Path) -> Vec<(String, u64)> {
    let out = Command::new("nm").arg(image).output().expect("run nm");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let value = u64::from_str_radix(fields.next()?, 16).ok()?;
            let _kind = fields.next()?;
            Some((fields.next()?.to_string(), value))
        })
        .collect()
}

/// Severity: wrong-output. Input: compiler-generated (gcc -O1 C firmware
/// with initialised data but no zero-initialised data, so its `.bss` input
/// is the assembler's empty one) linked with a CubeMX-shaped script whose
/// `.bss` defines `_sbss = .; __bss_start__ = _sbss; ... _ebss = .;
/// __bss_end__ = _ebss;` without a `. = ALIGN(..)` statement (found by
/// fuzzing STM32CubeMX `.bss` layouts; x86-64, aarch64 and riscv64 objects
/// alike).
///
/// GNU ld evaluates `__bss_start__ = _sbss` inside the output section as
/// the same section-relative address, so with an empty `.bss` all four
/// symbols are the end of `.data` (GNU ld 2.44: 0x20000004). bald gets
/// `_sbss`/`_ebss` right but adds the section's address twice for every
/// symbol defined from another script symbol in an output section whose
/// inputs are all empty: `__bss_start__`/`__bss_end__` are 0x40000008, far
/// outside the 64 KiB RAM region (the same for `.data` with only empty
/// inputs, `x = .; ... y = x;`, `y = x + 1` or `y = x + SIZEOF(.bss)`; any
/// `. = ` statement in the section avoids it). Debuggers and map/size tools
/// show the wrong addresses, and a startup that clears `__bss_end__ -
/// __bss_start__` bytes (newlib's crt0 `memset`) gets a garbage length when
/// only one of the pair is such an alias.
#[test]
fn gnu_alias_in_an_empty_output_section_is_not_relocated_twice() {
    if !have("gcc") || !have("nm") {
        eprintln!("skipping: gcc or nm is missing");
        return;
    }
    let t = TestDir::new();
    let src = write(
        &t,
        "app.c",
        "int ticks = 1;\nconst int limits[2] = { 3, 4 };\n\
         void Reset_Handler(void) { while (ticks < limits[1]) ticks++; }\n",
    );
    let out = Command::new("gcc").args(["-O1", "-c"]).arg(&src).arg("-o").arg(t.path("app.o")).output().expect("gcc");
    assert!(out.status.success(), "gcc: {}", String::from_utf8_lossy(&out.stderr));
    write(
        &t,
        "flash.ld",
        "MEMORY\n{\n  FLASH (rx)  : ORIGIN = 0x08000000, LENGTH = 256K\n  RAM   (rwx) : ORIGIN = 0x20000000, LENGTH = 64K\n}\n\
         ENTRY(Reset_Handler)\nSECTIONS\n{\n\
         \x20 .text : { KEEP(*(.isr_vector)) *(.text*) *(.rodata*) _etext = .; } > FLASH\n\
         \x20 _sidata = LOADADDR(.data);\n\
         \x20 .data : { _sdata = .; *(.data*) _edata = .; } > RAM AT > FLASH\n\
         \x20 .bss :\n  {\n    _sbss = .;\n    __bss_start__ = _sbss;\n    *(.bss*)\n    *(COMMON)\n\
         \x20   _ebss = .;\n    __bss_end__ = _ebss;\n  } > RAM\n  end = .;\n}\n",
    );
    let ld = bald_as(&t, "ld");
    let out = link(&t, &ld, &["-T", "flash.ld", "app.o", "-o", "app.elf"]);
    assert!(out.status.success(), "bald: {}", String::from_utf8_lossy(&out.stderr));
    let symbols = nm_values(&t.path("app.elf"));
    let value = |name: &str| symbols.iter().find(|s| s.0 == name).map(|s| s.1);
    let edata = value("_edata").expect("_edata");
    assert_eq!(edata, 0x2000_0004, "{symbols:x?}");
    // GNU ld 2.44: _sbss, __bss_start__, _ebss and __bss_end__ all 0x20000004.
    for name in ["_sbss", "__bss_start__", "_ebss", "__bss_end__"] {
        assert_eq!(value(name), Some(edata), "{name}: {symbols:x?}");
    }
}

/// `(p_vaddr, p_paddr, p_filesz)` of each PT_LOAD.
fn loads(image: &Path) -> Vec<(u64, u64, u64)> {
    let out = Command::new("readelf").args(["-lW"]).arg(image).output().expect("run readelf");
    let hex = |s: &str| u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap();
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|line| line.trim_start().starts_with("LOAD"))
        .map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            (hex(f[2]), hex(f[3]), hex(f[4]))
        })
        .collect()
}

/// Severity: wrong-output. Input: compiler-generated (clang Cortex-M C with
/// two overlay modules) linked with a firmware script in the style of the
/// GNU ld manual's `OVERLAY 0x100 : AT (...)` example, placed between a
/// `.data > RAM AT> FLASH` and the usual `.bss`/`._user_heap_stack > RAM`.
///
/// LLD's `assignOffsets` keeps the previous LMA offset only for a section
/// in the same memory region as the previous one; the overlay members have
/// no region, so `.bss` (`> RAM`) starts again at LMA = VMA and the RAM
/// PT_LOAD after the overlay has p_paddr 0x20000004 = p_vaddr (LLD 23;
/// LLD makes the `.bss`+heap segment PROGBITS, 0x614 file bytes). bald
/// carries the last overlay member's LMA offset over into `.bss`: that
/// segment's p_paddr is 0x27ffff46, no memory at all, so loaders and
/// flashers that place segments by physical address (QEMU's ELF loader,
/// OpenOCD/pyOCD) write it to a nonexistent address and `objcopy -O binary`
/// produces a ~512 MiB image. The same with `AT (0x08001000)`; a plain
/// section with `AT (...)` in the overlay's place, or GNU mode, is fine.
#[test]
fn lld_ram_section_after_an_overlay_loads_at_its_vma() {
    if !have("clang") || !have("readelf") {
        eprintln!("skipping: clang or readelf is missing");
        return;
    }
    let t = TestDir::new();
    let src = write(
        &t,
        "fw.c",
        "int counter = 1;\nint scratch[4];\n\
         __attribute__((section(\".ovl_a\"))) int filter_a(int x) { return x * 3; }\n\
         __attribute__((section(\".ovl_b\"))) int filter_b(int x) { return x * 5; }\n\
         void Reset_Handler(void) { scratch[0] = counter; for (;;); }\n",
    );
    let out = Command::new("clang")
        .args(["--target=thumbv7m-none-eabi", "-ffreestanding", "-O1", "-c"])
        .arg(&src)
        .arg("-o")
        .arg(t.path("fw.o"))
        .output()
        .expect("clang");
    assert!(out.status.success(), "clang: {}", String::from_utf8_lossy(&out.stderr));
    write(
        &t,
        "fw.ld",
        "MEMORY\n{\n  FLASH (rx)  : ORIGIN = 0x08000000, LENGTH = 256K\n  RAM   (rwx) : ORIGIN = 0x20000000, LENGTH = 64K\n}\n\
         ENTRY(Reset_Handler)\nSECTIONS\n{\n\
         \x20 .text : { *(.text*) *(.rodata*) } > FLASH\n\
         \x20 .data : { _sdata = .; *(.data*) _edata = .; } > RAM AT> FLASH\n\
         \x20 _sidata = LOADADDR(.data);\n\
         \x20 OVERLAY 0x00000100 : AT (LOADADDR(.data) + SIZEOF(.data))\n  {\n\
         \x20   .ovl_a { *(.ovl_a*) }\n    .ovl_b { *(.ovl_b*) }\n  }\n\
         \x20 .bss : { _sbss = .; *(.bss*) *(COMMON) _ebss = .; } > RAM\n\
         \x20 ._user_heap_stack : { . = ALIGN(8); PROVIDE(end = .); . = . + 0x600; } > RAM\n}\n",
    );
    let ld = bald_as(&t, "ld.lld");
    let out = link(&t, &ld, &["-T", "fw.ld", "fw.o", "-o", "fw.elf"]);
    assert!(out.status.success(), "bald: {}", String::from_utf8_lossy(&out.stderr));
    let all = loads(&t.path("fw.elf"));
    let ram: Vec<_> = all.iter().filter(|load| load.0 > 0x2000_0000).collect();
    assert!(!ram.is_empty(), "{all:x?}");
    for load in ram {
        assert_eq!(load.1, load.0, "RAM PT_LOAD after the overlay must load at its VMA (LLD 23): {all:x?}");
    }
}
