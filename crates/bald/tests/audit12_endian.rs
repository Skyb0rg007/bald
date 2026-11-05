#![cfg(target_os = "linux")]
//! Round-12 audit findings from the byte-order and word-size sweep of bald's
//! ELF writers (big-endian and 32-bit targets), compared with GNU ld and
//! LLD 23.

use std::path::{Path, PathBuf};
use std::process::Command;

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok};
use bald_test_support_base::elf_tools::{available, read_at_va, sym_addr};

/// The vector table of an NXP LPC (Cortex-M3) startup file, as LPCXpresso /
/// MCUXpresso projects ship it: word 7 is the checksum the boot ROM checks.
const LPC_STARTUP: &str = "\
	.syntax unified
	.cpu cortex-m3
	.thumb
	.section .isr_vector,\"a\",%progbits
	.globl g_pfnVectors
g_pfnVectors:
	.word _vStackTop
	.word ResetISR
	.word NMI_Handler
	.word HardFault_Handler
	.word 0, 0, 0
	.word __valid_user_code_checksum
	.text
	.globl ResetISR
	.type ResetISR,%function
	.thumb_func
ResetISR:
	b ResetISR
	.weak NMI_Handler
	.type NMI_Handler,%function
	.thumb_func
NMI_Handler:
	b NMI_Handler
	.weak HardFault_Handler
	.type HardFault_Handler,%function
	.thumb_func
HardFault_Handler:
	b HardFault_Handler
";

/// The memory layout and checksum lines of an LPCXpresso managed linker
/// script (LPC13xx/LPC17xx), trimmed.
const LPC_SCRIPT: &str = "\
MEMORY
{
  MFlash32 (rx) : ORIGIN = 0x0, LENGTH = 0x8000
  RamLoc8 (rwx) : ORIGIN = 0x10000000, LENGTH = 0x2000
}
ENTRY(ResetISR)
SECTIONS
{
  .text : ALIGN(4)
  {
    FILL(0xff)
    KEEP(*(.isr_vector))
    *(.text*)
    *(.rodata*)
  } > MFlash32
  .data : ALIGN(4) { *(.data*) } > RamLoc8 AT> MFlash32
  .bss : { *(.bss*) } > RamLoc8
  PROVIDE(_vStackTop = ORIGIN(RamLoc8) + LENGTH(RamLoc8));
  PROVIDE(__valid_user_code_checksum = 0 -
    (_vStackTop
    + (ResetISR + 1)
    + (NMI_Handler + 1)
    + (HardFault_Handler + 1)));
}
";

fn llvm_mc(t: &TestDir, triple: &str, name: &str, source: &str) -> PathBuf {
    let src = t.path(&format!("{name}.s"));
    std::fs::write(&src, source).unwrap();
    let obj = t.path(&format!("{name}.o"));
    output_ok(
        Command::new("llvm-mc").arg(format!("-triple={triple}")).arg("-filetype=obj").arg(&src).arg("-o").arg(&obj),
        "llvm-mc",
    );
    obj
}

/// Link with bald run as GNU `ld` (a symlink named `ld`).
fn gnu_link(t: &TestDir, script: &str, objects: &[&Path], out: &str) -> PathBuf {
    let linker = t.path("ld");
    if !linker.exists() {
        std::os::unix::fs::symlink(bald_executable(), &linker).unwrap();
    }
    let script_path = t.path(&format!("{out}.ld"));
    std::fs::write(&script_path, script).unwrap();
    let image = t.path(out);
    let output = Command::new(&linker)
        .env("BALD_CACHE", "0")
        .arg("-T")
        .arg(&script_path)
        .args(objects)
        .arg("-o")
        .arg(&image)
        .output()
        .expect("run bald");
    assert!(output.status.success(), "bald failed:\n{}", String::from_utf8_lossy(&output.stderr));
    image
}

/// Severity: runtime. Input: real-script:NXP LPCXpresso/MCUXpresso managed
/// linker script (LPC11xx/13xx/17xx `__valid_user_code_checksum`).
///
/// In GNU ld a Thumb function symbol's value in a linker-script expression
/// is its address without the Thumb bit: BFD's ARM backend clears bit 0 of
/// `STT_FUNC` symbols when it reads them and records the instruction set
/// separately (`ST_BRANCH_TO_THUMB`). NXP's generated scripts rely on this:
/// the LPC boot ROM accepts an image only if the first eight vector-table
/// words sum to zero, and the script computes word 7 as
/// `0 - (_vStackTop + (ResetISR + 1) + (NMI_Handler + 1) + ...)`, adding the
/// Thumb bit back by hand to match the `.word ResetISR` entries the
/// assembler/linker set it on. arm-linux-gnueabihf-ld 2.42 writes
/// 0xefffdf91 here and the vector table sums to 0. bald's GNU personality
/// evaluates `ResetISR` with bit 0 still set, so each `(handler + 1)` is one
/// too large, the checksum is 0xefffdf8e and the table sums to 3: the boot
/// ROM treats the flash as having no valid user code and stays in the ISP
/// bootloader. (The same rule makes `LONG(thumb_func)` and
/// `end - thumb_func` size words one off.)
#[test]
fn gnu_script_expressions_use_thumb_function_addresses_without_the_thumb_bit() {
    if !available("llvm-mc") {
        eprintln!("skipping: llvm-mc missing");
        return;
    }
    let t = TestDir::new();
    let object = llvm_mc(&t, "thumbv7m-none-eabi", "cr_startup", LPC_STARTUP);
    let image = gnu_link(&t, LPC_SCRIPT, &[&object], "firmware.axf");
    let table = read_at_va(&image, sym_addr(&image, "g_pfnVectors"), 32);
    let words: Vec<u32> = table.chunks(4).map(|word| u32::from_le_bytes(word.try_into().unwrap())).collect();
    assert_eq!(words[1], 0x21, "layout changed: vector table {words:#x?}");
    let sum = words.iter().fold(0u32, |sum, word| sum.wrapping_add(*word));
    // GNU ld: ResetISR, NMI_Handler and HardFault_Handler are 0x20, 0x24 and
    // 0x28 in the expression, so the checksum is 0 - 0x1000206f.
    assert_eq!(words[7], 0xefff_df91, "vector table {words:#x?}");
    assert_eq!(sum, 0, "the LPC boot ROM rejects a vector table that does not sum to zero: {words:#x?}");
}
