#![cfg(target_os = "linux")]
//! Round-17 sweep of the GNU script/layout repairs (default-script RELRO
//! bounds, empty default-section bounds, Thumb addresses in script
//! expressions), with the round-14/16 mutated-default-script fuzzers re-run
//! against the repaired binary. Expected behaviour is GNU ld's.

use std::path::{Path, PathBuf};
use std::process::Command;

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_base::elf_tools::{available, read_at_va, readelf_stdout, sym_addr};

/// A directory holding bald as `ld`, for `gcc -B` (GNU personality).
fn driver_dir(t: &TestDir) -> PathBuf {
    let dir = t.path("bald-bin");
    if !dir.exists() {
        std::fs::create_dir(&dir).unwrap();
        std::os::unix::fs::symlink(bald_executable(), dir.join("ld")).expect("symlink bald");
    }
    dir
}

/// Run bald as GNU `ld` (a symlink named `ld`) in the test directory.
fn gnu_ld(t: &TestDir, args: &[&str]) -> std::process::Output {
    Command::new(driver_dir(t).join("ld"))
        .env("BALD_CACHE", "0")
        .current_dir(t.path(""))
        .args(args)
        .output()
        .expect("run bald")
}

fn assemble(t: &TestDir, tool: &[&str], name: &str, source: &str) -> PathBuf {
    let src = t.path(&format!("{name}.s"));
    std::fs::write(&src, source).unwrap();
    let obj = t.path(&format!("{name}.o"));
    let out = Command::new(tool[0]).args(&tool[1..]).arg(&src).arg("-o").arg(&obj).output().expect("run assembler");
    assert!(out.status.success(), "{tool:?}: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

/// The raw `st_value` of a `.symtab` symbol (llvm-nm clears ARM's Thumb bit).
fn st_value(image: &Path, name: &str) -> u64 {
    let text = readelf_stdout(&["-s", "-W"], image);
    text.lines()
        .map(|line| line.split_whitespace().collect::<Vec<_>>())
        .find(|f| f.len() >= 8 && f[7] == name)
        .map(|f| u64::from_str_radix(f[1], 16).unwrap())
        .unwrap_or_else(|| panic!("no symbol {name}"))
}

fn le_words(bytes: &[u8]) -> Vec<u32> {
    bytes.chunks(4).map(|w| u32::from_le_bytes(w.try_into().unwrap())).collect()
}

/// A Cortex-M startup file in the CMSIS/STM32 style: the vector table names
/// every handler, and only `Reset_Handler` and `Default_Handler` are defined.
const CM_STARTUP: &str = "\
	.syntax unified
	.cpu cortex-m3
	.thumb
	.section .isr_vector,\"a\",%progbits
	.globl g_pfnVectors
g_pfnVectors:
	.word _estack
	.word Reset_Handler
	.word NMI_Handler
	.word HardFault_Handler
	.text
	.globl Reset_Handler
	.type Reset_Handler,%function
	.thumb_func
Reset_Handler:
	bl SysTick_Handler
	b Reset_Handler
	.globl Default_Handler
	.type Default_Handler,%function
	.thumb_func
Default_Handler:
	b Default_Handler
";

/// The handler-alias lines of a Cortex-M linker script (the pattern of
/// NXP/Nordic/TI SDK and many hand-written firmware scripts): unimplemented
/// handlers are aliased to `Default_Handler` in the script.
const CM_SCRIPT: &str = "\
MEMORY
{
  FLASH (rx)  : ORIGIN = 0x08000000, LENGTH = 64K
  RAM   (rwx) : ORIGIN = 0x20000000, LENGTH = 20K
}
ENTRY(Reset_Handler)
_estack = ORIGIN(RAM) + LENGTH(RAM);
PROVIDE(NMI_Handler = Default_Handler);
PROVIDE(HardFault_Handler = Default_Handler);
PROVIDE(SysTick_Handler = Default_Handler);
SECTIONS
{
  .isr_vector : { KEEP(*(.isr_vector)) } > FLASH
  .text : { *(.text*) } > FLASH
}
";

/// Severity: runtime. Input: real-script:Cortex-M firmware linker script
/// aliasing unimplemented handlers (`PROVIDE(NMI_Handler =
/// Default_Handler);`), with a CMSIS-style startup file.
///
/// GNU ld evaluates a Thumb function in an expression without bit 0 (the
/// repaired rule behind `LONG(func)` and NXP's checksum), but an assignment
/// whose right-hand side is a plain symbol name copies that symbol's type
/// and ARM branch type (`bfd_copy_link_hash_symbol_type`), so the alias is
/// a Thumb `STT_FUNC` again: arm-linux-gnueabihf-ld 2.42 writes
/// `NMI_Handler` = `HardFault_Handler` = `0x0800001b` in `.symtab` and in
/// the vector table, and `bl SysTick_Handler` stays a direct Thumb `bl`.
/// Since the round-17 Thumb repair bald's GNU personality gives every such
/// alias the even address (0x0800001a): the vector-table words lack the
/// Thumb bit, so the first NMI or fault on a Cortex-M (Thumb-only) core
/// raises an INVSTATE UsageFault/HardFault lockup, and `bl SysTick_Handler`
/// is routed through a Thumb-to-ARM interworking veneer that switches the
/// core to ARM state. (`x = DEFINED(f) ? f : 0` and `--defsym x=f` lose the
/// bit the same way; GNU keeps it.)
#[test]
fn gnu_script_alias_of_a_thumb_function_keeps_the_thumb_bit() {
    if !available("llvm-mc") {
        eprintln!("skipping: llvm-mc missing");
        return;
    }
    let t = TestDir::new();
    let object = assemble(&t, &["llvm-mc", "-triple=thumbv7m-none-eabi", "-filetype=obj"], "startup", CM_STARTUP);
    std::fs::write(t.path("cm.ld"), CM_SCRIPT).unwrap();
    let out = gnu_ld(&t, &["-T", "cm.ld", object.to_str().unwrap(), "-o", "firmware.elf"]);
    assert!(out.status.success(), "bald: {}", String::from_utf8_lossy(&out.stderr));
    let image = t.path("firmware.elf");
    let handler = st_value(&image, "Default_Handler");
    assert_eq!(handler & 1, 1, "Default_Handler is a Thumb function: {handler:#x}");
    let table = le_words(&read_at_va(&image, st_value(&image, "g_pfnVectors"), 16));
    let aliases = [st_value(&image, "NMI_Handler"), st_value(&image, "HardFault_Handler")];
    assert!(
        table[2] == handler as u32 && table[3] == handler as u32 && aliases.iter().all(|a| *a == handler),
        "script aliases of a Thumb function keep the Thumb bit (arm-linux-gnueabihf-ld 2.42: \
         NMI_Handler = HardFault_Handler = vector words = Default_Handler, odd); bald: Default_Handler {handler:#x}, symbols {aliases:#x?}, \
         vector table {table:#x?}"
    );
}

/// GNU ld 2.44's `ld --verbose -pie` data-segment statements for x86-64,
/// with the RW region page-aligned after `DATA_SEGMENT_ALIGN`.
const ALIGNED_DATA_SCRIPT: &str = "SECTIONS
{
  . = SEGMENT_START(\"text-segment\", 0) + SIZEOF_HEADERS;
  .text : { *(.text .text.*) }
  .rodata : { *(.rodata .rodata.*) }
  . = DATA_SEGMENT_ALIGN (CONSTANT (MAXPAGESIZE), CONSTANT (COMMONPAGESIZE));
  . = ALIGN(CONSTANT (MAXPAGESIZE));
  .data.rel.ro : { *(.data.rel.ro.local* .data.rel.ro .data.rel.ro.*) }
  .dynamic : { *(.dynamic) }
  .got : { *(.got) *(.igot) }
  . = DATA_SEGMENT_RELRO_END (SIZEOF (.got.plt) >= 24 ? 24 : 0, .);
  .got.plt : { *(.got.plt) *(.igot.plt) }
  .data : { *(.data .data.*) }
  .bss : { *(.dynbss) *(.bss .bss.*) *(COMMON) }
  . = DATA_SEGMENT_END (.);
}
";

/// Severity: rejection. Input: real-script:GNU ld 2.44 `ld --verbose -pie`
/// (also `-no-pie`, `-shared`, aarch64) with `. = ALIGN(CONSTANT
/// (MAXPAGESIZE));` (or `ALIGN(0x1000)`, or `.tdata ALIGN(64)`) after
/// `DATA_SEGMENT_ALIGN`, linking a hello-world program.
///
/// GNU ld lays the RELRO region out from the aligned cursor and links (the
/// program prints `hi`). bald refuses every such link with "the script's
/// layout does not settle: an expression and the addresses it produces keep
/// changing each other" (any C program; `-z norelro` and `. = . + 0x2000;`
/// link). The round-16 fuzzer logs have no such rejection; the round-17
/// rerun of the same mutations hits it on x86-64, i386, aarch64, riscv64,
/// arm and s390x, which points at the round-17 PT_GNU_RELRO start repair
/// (start at the first non-empty RELRO section) feeding back into
/// `DATA_SEGMENT_RELRO_END`.
#[test]
fn gnu_page_aligned_data_segment_after_data_segment_align_links() {
    if !(cfg!(target_arch = "x86_64") && available("gcc")) {
        eprintln!("skipping: needs an x86-64 host with gcc");
        return;
    }
    let t = TestDir::new();
    std::fs::write(t.path("pie.ld"), ALIGNED_DATA_SCRIPT).unwrap();
    std::fs::write(t.path("hi.c"), "#include <stdio.h>\nint main(void) { puts(\"hi\"); return 0; }\n").unwrap();
    let out = Command::new("gcc")
        .env("BALD_CACHE", "0")
        .current_dir(t.path(""))
        .arg(format!("-B{}/", driver_dir(&t).display()))
        .args(["-O2", "hi.c", "-Wl,-T,pie.ld", "-o", "hi"])
        .output()
        .expect("run gcc");
    assert!(
        out.status.success(),
        "GNU ld 2.44 links this script (and the program prints `hi`); bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let run = Command::new(t.path("hi")).output().expect("run hi");
    assert!(run.status.success() && run.stdout == b"hi\n", "program: {run:?}");
}

/// Severity: runtime. Input: realistic-asm (a freestanding program with
/// initialized `.data` and no `.bss`, linked `ld -n` for a compact image).
///
/// GNU ld's default script assigns `__bss_start = .;` before the (empty)
/// `.bss` statement and `_end = .;` after it, so with no BSS input both are
/// the end of `.data`, rounded for `_end` (x86-64 2.44: `__bss_start`
/// 0x401081, `_end` 0x401088; i386, aarch64 and riscv64 likewise). Under
/// `-n`/`--nmagic` bald writes `__bss_start` = `_end` = 0 on all four
/// targets (without `-n`, and with `-N`, it matches GNU). `_end` is the heap
/// start of every freestanding `sbrk`/`brk` allocator and the end of the
/// startup BSS clear `[__bss_start, _end)`: the program's first allocation
/// lands at address 0 (or `brk(_end)` fails), and a clear loop from 0 to 0
/// silently does nothing.
#[test]
fn gnu_nmagic_image_without_bss_keeps_bss_start_and_end_at_the_data_end() {
    if !(cfg!(target_arch = "x86_64") && available("as") && available("nm")) {
        eprintln!("skipping: needs an x86-64 host with as and nm");
        return;
    }
    let t = TestDir::new();
    let object = assemble(&t, &["as"], "prog", ".globl _start\n.text\n_start: ret\n.data\nvalue: .quad 1\n");
    let out = gnu_ld(&t, &["-n", object.to_str().unwrap(), "-o", "prog"]);
    assert!(out.status.success(), "bald: {}", String::from_utf8_lossy(&out.stderr));
    let image: &Path = &t.path("prog");
    let (edata, bss_start, end) = (sym_addr(image, "_edata"), sym_addr(image, "__bss_start"), sym_addr(image, "_end"));
    assert!(
        bss_start == edata && end >= edata && end - edata < 8,
        "with no .bss, __bss_start is _edata and _end the next aligned address (GNU ld 2.44: \
         _edata = __bss_start = 0x401081, _end = 0x401088); bald: _edata {edata:#x}, \
         __bss_start {bss_start:#x}, _end {end:#x}"
    );
}

#[test]
fn gnu_nmagic_empty_bss_still_aligns_its_logical_cursor() {
    if !available("as") {
        return;
    }
    for alignment in [8, 4096] {
        let t = TestDir::new();
        let object = assemble(
            &t,
            &["as"],
            "prog",
            &format!(".globl _start\n.text\n_start: ret\n.data\n.quad 1\n.bss\n.balign {alignment}\n"),
        );
        let out = gnu_ld(&t, &["-n", object.to_str().unwrap(), "-o", "prog"]);
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let image = t.path("prog");
        let data_end = sym_addr(&image, "_edata");
        let expected = (data_end + alignment - 1) & !(alignment - 1);
        assert_eq!(sym_addr(&image, "__bss_start"), expected);
        assert_eq!(sym_addr(&image, "_end"), expected);
    }
}
