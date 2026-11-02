#![cfg(target_os = "linux")]
//! Linker scripts modelled on real projects (gnu-efi, Linux vDSO,
//! cortex-m-rt, riscv-rt, STM32CubeMX, U-Boot, ...) where bald's GNU or
//! ld.lld personality diverges from GNU ld 2.44 or LLD 23 (round 4).
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use bald_test_support_base::elf_tools::{available, readelf_stdout};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// Run bald under `personality` (`ld` or `ld.lld`) with `args`.
fn bald(t: &TestDir, personality: &str, args: &[&str]) -> Output {
    let linker = t.path(personality);
    if !linker.exists() {
        std::os::unix::fs::symlink(bald_executable(), &linker).unwrap();
    }
    Command::new(&linker).env("BALD_CACHE", "0").args(args).output().expect("run bald")
}

/// Link `objects` with `script` under `personality`, requiring success.
fn link(t: &TestDir, personality: &str, script: &str, objects: &[&Path], args: &[&str], out: &str) -> PathBuf {
    let script_path = t.path(&format!("{out}.ld"));
    std::fs::write(&script_path, script).unwrap();
    let image = t.path(out);
    let mut all: Vec<String> = args.iter().map(|arg| (*arg).to_string()).collect();
    all.extend(["-T".to_string(), script_path.display().to_string()]);
    all.extend(objects.iter().map(|object| object.display().to_string()));
    all.extend(["-o".to_string(), image.display().to_string()]);
    let refs: Vec<&str> = all.iter().map(String::as_str).collect();
    let output = bald(t, personality, &refs);
    assert!(output.status.success(), "{personality} failed:\n{}", String::from_utf8_lossy(&output.stderr));
    image
}

/// Assemble `source` for `triple` with llvm-mc.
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

/// `(flags, sections)` of every PT_LOAD, from `readelf -lW`.
fn loads(image: &Path) -> Vec<(String, Vec<String>)> {
    let text = readelf_stdout(&["-lW"], image);
    let flags: Vec<String> = text
        .lines()
        .filter(|line| line.trim_start().starts_with("LOAD"))
        .map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            fields[7..fields.len() - 1].join(" ")
        })
        .collect();
    let mapping: Vec<Vec<String>> = text
        .split("Segment Sections...")
        .nth(1)
        .unwrap_or("")
        .lines()
        .skip(1)
        .map(|line| line.split_whitespace().skip(1).map(str::to_string).collect())
        .collect();
    let kinds: Vec<bool> = text
        .lines()
        .skip_while(|line| !line.contains("Program Headers:"))
        .skip(2)
        .take_while(|line| !line.trim().is_empty())
        .filter(|line| !line.contains("[Requesting"))
        .map(|line| line.trim_start().starts_with("LOAD"))
        .collect();
    let load_sections: Vec<Vec<String>> =
        kinds.iter().zip(mapping).filter(|(is_load, _)| **is_load).map(|(_, sections)| sections).collect();
    flags.into_iter().zip(load_sections).collect()
}

/// The gnu-efi `elf_x86_64_efi.lds` layout, trimmed: `ImageBase` at 0, the
/// hash tables first, `_DYNAMIC = .` assigned right before `.dynamic`.
const GNU_EFI_SCRIPT: &str = "\
SECTIONS
{
  . = 0;
  ImageBase = .;
  .hash : { *(.hash) }
  .gnu.hash : { *(.gnu.hash) }
  . = ALIGN(4096);
  .text : { _text = .; *(.text) *(.text.*) *(.plt) . = ALIGN(16); }
  _etext = .;
  . = ALIGN(4096);
  .data : { _data = .; *(.got.plt) *(.got) *(.data*) *(.bss*) *(COMMON) }
  _edata = .;
  . = ALIGN(4096);
  _DYNAMIC = .;
  .dynamic : { *(.dynamic) }
  . = ALIGN(4096);
  .rela : { *(.rela.text*) *(.rela.data*) *(.rela.got) *(.rela.dyn) }
  . = ALIGN(4096);
  .dynsym : { *(.dynsym) }
  . = ALIGN(4096);
  .dynstr : { *(.dynstr) }
  .comment 0 : { *(.comment) }
}
";

/// gnu-efi's `crt0-efi-x86_64.S` (trimmed): the self-relocator gets
/// `_DYNAMIC` PC-relatively.
const GNU_EFI_CRT0: &str = "\
	.text
	.globl _start
	.type _start,%function
_start:
	subq $8, %rsp
	xorl %edi, %edi
	lea _DYNAMIC(%rip), %rsi
	call _relocate
	addq $8, %rsp
	ret
	.globl _relocate
	.type _relocate,%function
_relocate:
	movq %rsi, %rax
	ret
	.data
	.quad _start
	.section .note.GNU-stack,\"\",@progbits
";

/// Severity: wrong-output. Input: real-script:gnu-efi elf_x86_64_efi.lds.
/// `_DYNAMIC` is a linker-reserved symbol: GNU ld defines it as a hidden
/// linkage symbol when it creates `.dynamic`
/// (`_bfd_elf_define_linkage_sym`), and LLD adds it as a hidden reserved
/// symbol; a script assignment (`_DYNAMIC = .;`, which gnu-efi's EFI scripts
/// make right before `.dynamic`) only sets its value. Both GNU ld 2.44 and
/// LLD 23 keep it out of `.dynsym` (and local in `.symtab`). bald turns
/// the assigned `_DYNAMIC` into an ordinary global, exported from every
/// EFI application's `.so` stage; without `-Bsymbolic` the startup code's
/// `lea _DYNAMIC(%rip)` then binds to a preemptible symbol and bald refuses
/// the link ("R_X86_64_PC32 against `_DYNAMIC` cannot bind to a preemptible
/// symbol") that both reference linkers accept.
#[test]
fn script_assigned_dynamic_symbol_stays_hidden() {
    if !elf_x86_64_host() {
        eprintln!("skipping: no x86-64 ELF host");
        return;
    }
    let mut t = TestDir::new();
    let crt0 = t.obj("crt0.s", GNU_EFI_CRT0, &[]);
    for personality in ["ld", "ld.lld"] {
        // gnu-efi's own command line: -shared -Bsymbolic.
        let image = link(
            &t,
            personality,
            GNU_EFI_SCRIPT,
            &[&crt0],
            &["-nostdlib", "-shared", "-Bsymbolic", "-z", "nocombreloc"],
            "app.so",
        );
        let dynsyms = readelf_stdout(&["--dyn-syms", "-W"], &image);
        assert!(!dynsyms.contains(" _DYNAMIC"), "{personality}: _DYNAMIC exported:\n{dynsyms}");
        // Without -Bsymbolic the PC-relative reference must still link.
        let script_path = t.path("app.so.ld");
        let out = t.path("plain.so");
        let output = bald(
            &t,
            personality,
            &[
                "-nostdlib",
                "-shared",
                "-T",
                script_path.to_str().unwrap(),
                crt0.to_str().unwrap(),
                "-o",
                out.to_str().unwrap(),
            ],
        );
        assert!(output.status.success(), "{personality}: {}", String::from_utf8_lossy(&output.stderr));
    }
}

/// cortex-m-rt's `link.x` (trimmed to the parts that matter here) with a
/// `memory.x`: the vector table, then code, then read-only data in FLASH.
const CORTEX_M_RT_SCRIPT: &str = "\
MEMORY
{
  FLASH : ORIGIN = 0x08000000, LENGTH = 256K
  RAM : ORIGIN = 0x20000000, LENGTH = 64K
}
ENTRY(Reset);
EXTERN(__RESET_VECTOR);
SECTIONS
{
  PROVIDE(_ram_start = ORIGIN(RAM));
  PROVIDE(_ram_end = ORIGIN(RAM) + LENGTH(RAM));
  PROVIDE(_stack_start = _ram_end);
  .vector_table ORIGIN(FLASH) :
  {
    __vector_table = .;
    LONG(_stack_start & 0xFFFFFFF8);
    KEEP(*(.vector_table.reset_vector));
    __reset_vector = .;
    KEEP(*(.vector_table.exceptions));
    __eexceptions = .;
    KEEP(*(.vector_table.interrupts));
  } > FLASH
  PROVIDE(_stext = ADDR(.vector_table) + SIZEOF(.vector_table));
  .text _stext :
  {
    __stext = .;
    *(.Reset);
    *(.text .text.*);
    . = ALIGN(4);
    __etext = .;
  } > FLASH
  .rodata : ALIGN(4)
  {
    . = ALIGN(4);
    __srodata = .;
    *(.rodata .rodata.*);
    . = ALIGN(4);
    __erodata = .;
  } > FLASH
  .data : ALIGN(4)
  {
    . = ALIGN(4);
    __sdata = .;
    *(.data .data.*);
    . = ALIGN(4);
  } > RAM AT>FLASH
  /DISCARD/ : { *(.ARM.exidx); *(.ARM.exidx.*); *(.ARM.extab.*); }
}
";

const CORTEX_M_OBJECT: &str = "\
	.syntax unified
	.thumb
	.section .vector_table.reset_vector,\"a\",%progbits
	.globl __RESET_VECTOR
__RESET_VECTOR:
	.word Reset
	.section .Reset,\"ax\",%progbits
	.globl Reset
	.type Reset,%function
	.thumb_func
Reset:
	ldr r0, =table
	ldr r0, [r0]
	b Reset
	.section .rodata.table,\"a\",%progbits
table:
	.word 0x12345678, 0x9abcdef0
	.data
	.word 1
";

/// Severity: wrong-output. Input: real-script:cortex-m-rt link.x.
/// LLD's `createPhdrs` opens a new PT_LOAD whenever an output section's
/// segment flags change (with the default `--rosegment`), whether or not
/// the sections share a page, and docs/compatibility.md says bald's ld.lld
/// mode breaks LOADs on a change of permissions "as in lld". With
/// cortex-m-rt's layout LLD 23 writes `R` (.vector_table), `R E` (.text),
/// `R` (.rodata), `RW` (.data); the riscv-rt layout (`.text` then `.rodata`
/// in one region) likewise gets an `R E` and an `R` LOAD. Run as `ld.lld`,
/// bald folds the read-only sections into the code LOAD, `R E`
/// [.vector_table .text .rodata], so the vector table and all constant data
/// are mapped executable (the flags MPU/PMP region generators and ELF
/// loaders take from the program headers).
#[test]
fn lld_script_read_only_sections_beside_code_get_their_own_load() {
    if !available("llvm-mc") {
        eprintln!("skipping: llvm-mc missing");
        return;
    }
    let t = TestDir::new();
    let object = llvm_mc(&t, "thumbv7em-none-eabihf", "rt", CORTEX_M_OBJECT);
    let image = link(&t, "ld.lld", CORTEX_M_RT_SCRIPT, &[&object], &[], "firmware.elf");
    let segments = loads(&image);
    let text = readelf_stdout(&["-lW"], &image);
    for (flags, sections) in &segments {
        let has_code = sections.iter().any(|section| section == ".text");
        if sections.iter().any(|section| section == ".vector_table" || section == ".rodata") {
            assert!(!has_code && !flags.contains('E'), "read-only data mapped executable:\n{text}");
        }
    }
    // LLD 23: R / R E / R / RW.
    let kinds: Vec<&str> = segments.iter().map(|(flags, _)| flags.as_str()).collect();
    assert_eq!(kinds, ["R", "R E", "R", "RW"], "{text}");
}

/// rp235x-hal's `memory.x` (trimmed): two INSERTed sections around the
/// boot block and an `_stext` override that cortex-m-rt's `link.x` only
/// `PROVIDE`s.
const RP235X_MEMORY_X: &str = "\
MEMORY {
    FLASH : ORIGIN = 0x10000000, LENGTH = 2048K
    RAM : ORIGIN = 0x20000000, LENGTH = 512K
}
SECTIONS {
    .start_block : ALIGN(4)
    {
        __start_block_addr = .;
        KEEP(*(.start_block));
    } > FLASH
} INSERT AFTER .vector_table;
_stext = ADDR(.start_block) + SIZEOF(.start_block);
SECTIONS {
    .bi_entries : ALIGN(4)
    {
        __bi_entries_start = .;
        KEEP(*(.bi_entries));
        . = ALIGN(4);
        __bi_entries_end = .;
    } > FLASH
} INSERT AFTER .text;
";

/// cortex-m-rt's `link.x` head (trimmed), which `INCLUDE`s `memory.x`.
const CORTEX_M_RT_LINK_X: &str = "\
INCLUDE memory.x
ENTRY(Reset);
SECTIONS
{
  .vector_table ORIGIN(FLASH) :
  {
    __vector_table = .;
    KEEP(*(.vector_table.reset_vector));
  } > FLASH
  PROVIDE(_stext = ADDR(.vector_table) + SIZEOF(.vector_table));
  .text _stext :
  {
    __stext = .;
    *(.Reset);
    *(.text .text.*);
    . = ALIGN(4);
    __etext = .;
  } > FLASH
  .rodata : ALIGN(4) { *(.rodata .rodata.*); } > FLASH
}
";

/// Severity: rejection. Input: real-script:rp235x-hal memory.x with cortex-m-rt link.x.
/// A script assignment defines its symbol, so a later `PROVIDE` of the same
/// name does nothing, and `SECTIONS { ... } INSERT AFTER .text;` only adds
/// sections: LLD 23 (and GNU ld 2.44) give `_stext` the memory.x value, the
/// end of the INSERTed `.start_block`, and place `.text` there
/// (0x1000001c). Run as `ld.lld`, bald lets link.x's
/// `PROVIDE(_stext = ADDR(.vector_table) + SIZEOF(.vector_table))` win as
/// soon as an INSERT block follows the assignment (without the second
/// INSERT, or with the assignment after it, bald is right): `.text` lands
/// on `.start_block` and the link fails with "section .text LMA ...
/// overlaps section .start_block". Without the boot block the same rule
/// silently moves `.text` to the PROVIDE address.
#[test]
fn lld_assignment_before_insert_beats_a_later_provide() {
    if !elf_x86_64_host() {
        eprintln!("skipping: no x86-64 ELF host");
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "rt.s",
        ".section .vector_table.reset_vector,\"a\",@progbits\n.long 0x20001000, 0x10000101\n\
         .section .start_block,\"a\",@progbits\n.long 0xffffded3, 0x10210142, 0x1ff, 0, 0xab123579\n\
         .section .bi_entries,\"a\",@progbits\n.long 0x10000300\n\
         .text\n.globl Reset\nReset: jmp Reset\n",
        &[],
    );
    std::fs::write(t.path("memory.x"), RP235X_MEMORY_X).unwrap();
    let dir = t.path("");
    let image = link(&t, "ld.lld", CORTEX_M_RT_LINK_X, &[&object], &["-L", dir.to_str().unwrap()], "firmware.elf");
    let sections = readelf_stdout(&["-SW"], &image);
    // LLD 23: .start_block 0x10000008 (0x14 bytes), .text 0x1000001c.
    let text = sections.lines().find(|line| line.contains("] .text ")).unwrap_or("");
    assert!(text.contains("000000001000001c"), "{sections}");
}

/// The nRF5 SDK's `nrf_common.ld` (trimmed): `__etext` is assigned between
/// output sections and is the load address of `.data`.
const NRF_COMMON_LD: &str = "\
ENTRY(Reset_Handler)
SECTIONS
{
    .text :
    {
        KEEP(*(.isr_vector))
        *(.text*)
        *(.rodata*)
    } > FLASH
    .ARM.extab :
    {
        *(.ARM.extab* .gnu.linkonce.armextab.*)
    } > FLASH
    __exidx_start = .;
    .ARM.exidx :
    {
        *(.ARM.exidx* .gnu.linkonce.armexidx.*)
    } > FLASH
    __exidx_end = .;
    . = ALIGN(4);
    __etext = .;
    .data : AT (__etext)
    {
        __data_start__ = .;
        *(.data*)
        . = ALIGN(4);
        __data_end__ = .;
    } > RAM
    .bss :
    {
        . = ALIGN(4);
        __bss_start__ = .;
        *(.bss*)
        *(COMMON)
        . = ALIGN(4);
        __bss_end__ = .;
    } > RAM
}
";

/// The nRF5 SDK's per-device script (`nrf52832_xxaa.ld`, trimmed): an
/// INSERTed observer section, then `INCLUDE \"nrf_common.ld\"`.
const NRF52832_LD: &str = "\
MEMORY
{
  FLASH (rx) : ORIGIN = 0x0, LENGTH = 0x80000
  RAM (rwx) :  ORIGIN = 0x20000000, LENGTH = 0x10000
}
SECTIONS
{
  .sdh_soc_observers :
  {
    PROVIDE(__start_sdh_soc_observers = .);
    KEEP(*(SORT(.sdh_soc_observers*)))
    PROVIDE(__stop_sdh_soc_observers = .);
  } > FLASH
} INSERT AFTER .text

INCLUDE \"nrf_common.ld\"
";

/// Severity: rejection. Input: real-script:nRF5 SDK nrf52832_xxaa.ld + nrf_common.ld.
/// When a `-T` script holds a full `SECTIONS` layout as well as an `INSERT`
/// fragment, GNU ld uses the full layout in place of its default script and
/// splices the fragment into it; assignments between the layout's output
/// sections (`__etext = .;`) are evaluated where they stand. GNU ld 2.44
/// gives `__etext` 0x18 (after `.text` and the inserted
/// `.sdh_soc_observers`) and loads `.data` there. bald's GNU personality
/// evaluates such an assignment as 0 once the script also has an INSERT
/// fragment (`AT (__etext)` included), so `.data`'s load address lands on
/// `.text` and the link fails with "section .data LMA [0, 7] overlaps
/// section .text LMA"; every nRF5 SDK application script has this shape.
/// (Without the INSERT fragment bald matches GNU; ld.lld mode is right.)
#[test]
fn gnu_assignment_between_sections_survives_an_insert_fragment() {
    if !elf_x86_64_host() {
        eprintln!("skipping: no x86-64 ELF host");
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "app.s",
        ".section .isr_vector,\"a\"\n.long 0x20010000, Reset_Handler\n\
         .text\n.globl Reset_Handler\nReset_Handler: mov $__etext, %eax\n mov $__data_start__, %ebx\n jmp Reset_Handler\n\
         .section .sdh_soc_observers0,\"a\"\n.long 0x55\n.data\n.long 3, 4\n.bss\n.zero 8\n",
        &[],
    );
    std::fs::write(t.path("nrf_common.ld"), NRF_COMMON_LD).unwrap();
    let dir = t.path("");
    let image = link(&t, "ld", NRF52832_LD, &[&object], &["-L", dir.to_str().unwrap()], "app.elf");
    // GNU ld 2.44: __etext = 0x18, the RW LOAD's p_paddr.
    let symbols = readelf_stdout(&["-sW"], &image);
    let etext = symbols.lines().find(|line| line.ends_with(" __etext")).unwrap_or("");
    assert!(etext.contains("0000000000000018"), "{symbols}");
    let headers = readelf_stdout(&["-lW"], &image);
    assert!(headers.contains("0x0000000020000000 0x0000000000000018"), "{headers}");
}
