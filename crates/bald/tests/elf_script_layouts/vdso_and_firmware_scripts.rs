#![cfg(target_os = "linux")]
//! Linker scripts modelled on real projects (Linux arm64 vDSO and kernel,
//! STM32/Mbed firmware link maps) where bald's GNU or ld.lld personality
//! diverges from GNU ld 2.44 or LLD 23 (round 6).
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok};
use bald_test_support_base::elf_tools::available;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// Run bald under `personality` (`ld` or `ld.lld`) with `args`.
fn bald(t: &TestDir, personality: &str, args: &[&str]) -> Output {
    let linker = t.path(personality);
    if !linker.exists() {
        std::os::unix::fs::symlink(bald_executable(), &linker).unwrap();
    }
    Command::new(&linker).env("BALD_CACHE", "0").current_dir(t.dir.path()).args(args).output().expect("run bald")
}

/// Link with `script` under `personality`, requiring success.
fn link(t: &TestDir, personality: &str, script: &str, args: &[&str], out: &str) -> PathBuf {
    std::fs::write(t.path(&format!("{out}.lds")), script).unwrap();
    let script_name = format!("{out}.lds");
    let mut all: Vec<&str> = args.to_vec();
    all.extend(["-T", &script_name, "-o", out]);
    let output = bald(t, personality, &all);
    assert!(output.status.success(), "{personality} failed:\n{}", String::from_utf8_lossy(&output.stderr));
    t.path(out)
}

/// Compile or assemble `source` (named `name`) with clang for `target`.
fn clang(t: &TestDir, target: &str, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let src = t.path(name);
    std::fs::write(&src, source).unwrap();
    let obj = src.with_extension("o");
    output_ok(
        Command::new("clang").arg(format!("--target={target}")).args(flags).arg("-c").arg(&src).arg("-o").arg(&obj),
        "clang",
    );
    obj
}

/// `(stdout, stderr)` of `llvm-readelf <args> <image>`.
fn llvm_readelf(args: &[&str], image: &Path) -> (String, String) {
    let output = Command::new("llvm-readelf").args(args).arg(image).output().expect("run llvm-readelf");
    (String::from_utf8_lossy(&output.stdout).into_owned(), String::from_utf8_lossy(&output.stderr).into_owned())
}

/// The arm64 vDSO's linker script (arch/arm64/kernel/vdso/vdso.lds.S,
/// trimmed): every note gathers into one `.note` output section.
const VDSO_LDS: &str = r#"
SECTIONS
{
	. = SIZEOF_HEADERS;
	.hash		: { *(.hash) }			:text
	.gnu.hash	: { *(.gnu.hash) }
	.dynsym		: { *(.dynsym) }
	.dynstr		: { *(.dynstr) }
	.gnu.version	: { *(.gnu.version) }
	.gnu.version_d	: { *(.gnu.version_d) }
	.gnu.version_r	: { *(.gnu.version_r) }
	.dynamic	: { *(.dynamic) }		:text	:dynamic
	.rela.dyn	: ALIGN(8) { *(.rela .rela*) }
	.rodata		: { *(.rodata*) *(.got) *(.got.plt) *(.plt) *(.plt.*) *(.iplt) *(.igot .igot.plt) } :text
	.note		: { *(.note.*) }		:text	:note
	. = ALIGN(16);
	.text		: { *(.text*) }			:text	=0xd503201f
	PROVIDE (__etext = .);
	PROVIDE (_etext = .);
	PROVIDE (etext = .);
	/DISCARD/	: { *(.data .data.* .sdata* .bss .sbss) }
}
PHDRS
{
	text		PT_LOAD		FLAGS(5) FILEHDR PHDRS;
	dynamic		PT_DYNAMIC	FLAGS(4);
	note		PT_NOTE		FLAGS(4);
}
VERSION
{
	LINUX_2.6.39 {
	global:
		__kernel_clock_gettime;
	local: *;
	};
}
"#;

/// Severity: wrong-output. Input: real-script:Linux arm64 vDSO `vdso.lds.S`
/// (`LLVM=1` build of a BTI kernel), compiler-generated object.
///
/// LLD 23 synthesizes the merged `.note.gnu.property` after its
/// `.note.gnu.build-id`, so when a script gathers both with
/// `.note : { *(.note.*) }` the 4-aligned, 36-byte build-id note comes
/// first and the 8-aligned property note after it, padded to 8: every note
/// of the 8-aligned PT_NOTE parses. bald run as `ld.lld` puts the property
/// note (where the object's input stood) first and the build-id after it at
/// offset 0x20, so the section ends 4 bytes short of the build-id note's
/// 8-aligned size: `readelf -n` reports "ELF note overflows container" and
/// shows no Build ID, so perf, gdb and the kernel's own vDSO build-id lookup
/// cannot identify the vDSO. (GNU ld puts the build-id last too, and bald's
/// GNU personality matches it.)
#[test]
fn lld_script_gathered_notes_keep_the_build_id_first() {
    if !available("clang") || !available("llvm-readelf") {
        eprintln!("skipping: clang or llvm-readelf missing");
        return;
    }
    let t = TestDir::new();
    clang(
        &t,
        "aarch64-linux-gnu",
        "vgettimeofday.c",
        "int __kernel_clock_gettime(int clock) { return clock + 1; }\n",
        &["-O2", "-fPIC", "-mbranch-protection=standard"],
    );
    let image = link(
        &t,
        "ld.lld",
        VDSO_LDS,
        &[
            "-shared",
            "-soname=linux-vdso.so.1",
            "--hash-style=sysv",
            "-z",
            "max-page-size=4096",
            "-z",
            "common-page-size=4096",
            "-Bsymbolic",
            "--build-id=sha1",
            "-n",
            "-z",
            "force-bti",
            "vgettimeofday.o",
        ],
        "vdso.so",
    );
    let (notes, warnings) = llvm_readelf(&["-n"], &image);
    assert!(
        notes.contains("NT_GNU_BUILD_ID") && notes.contains("NT_GNU_PROPERTY_TYPE_0") && !warnings.contains("warning"),
        "the vDSO's build-id note is unreadable (LLD 23 lists the build-id, then the property note):\n{notes}{warnings}"
    );
}

/// The parts of arch/arm64/kernel/vmlinux.lds.S that matter here: the
/// relocatable kernel's dynamic tables are discarded, its RELA and RELR
/// relocations kept for the kernel to apply to itself.
const ARM64_VMLINUX_LDS: &str = r#"
OUTPUT_ARCH(aarch64)
ENTRY(_text)
jiffies = jiffies_64;
SECTIONS
{
	/DISCARD/ : {
		*(.interp .dynamic)
		*(.dynsym .dynstr .hash .gnu.hash)
		*(.exitcall.exit) *(.discard) *(.discard.*) *(.note.GNU-stack)
	}
	. = 0xffff800080000000;
	.head.text : {
		_text = .;
		KEEP(*(.head.text))
	}
	.text : ALIGN(0x00010000) {
		_stext = .;
		*(.text .text.*)
	}
	. = ALIGN(0x00010000);
	_etext = .;
	.rodata : { *(.rodata .rodata.*) }
	.rela.dyn : ALIGN(8) {
		__rela_start = .;
		*(.rela .rela*)
		__rela_end = .;
	}
	.relr.dyn : ALIGN(8) {
		__relr_start = .;
		*(.relr.dyn)
		__relr_end = .;
	}
	. = ALIGN(0x00010000);
	_sdata = .;
	.data : { *(.data .data.*) jiffies_64 = .; QUAD(0) }
	_edata = .;
	. = ALIGN(4096);
	__bss_start = .;
	.bss : { *(.bss .bss.*) }
	__bss_stop = .;
	_end = .;
	.comment 0 : { *(.comment) }
}
"#;

const ARM64_HEAD: &str = "\t.section \".head.text\",\"ax\"\n\tb primary_entry\n\
     \t.text\n\t.globl primary_entry\nprimary_entry:\n\tadrp x0, ptrs\n\tret\n\
     \t.data\n\t.globl ptrs\nptrs:\t.byte 1\n\t.quad primary_entry\n\t.quad _text\n";

/// Severity: wrong-output. Input: real-script:Linux arm64 `vmlinux.lds.S`
/// (`CONFIG_RELOCATABLE`, linked `-shared -Bsymbolic`), realistic-asm.
///
/// When a script discards `.dynsym` (the arm64 kernel, and U-Boot's
/// `/DISCARD/ : { *(.dynsym) }`), GNU ld 2.44 and LLD 23 keep `.rela.dyn`
/// with `sh_link` 0: there is no dynamic symbol table and its RELATIVE
/// entries name no symbol. bald, in both personalities, points `sh_link` at
/// the static `.symtab` instead. `llvm-objcopy`/`llvm-strip` refuse such a
/// file ("Link field value N in section .rela.dyn is not a symbol table"),
/// so `make LLVM=1`'s `llvm-objcopy -O binary vmlinux Image` step (and
/// U-Boot's `u-boot.bin`) fails. (A `.dynsym` placed under another name
/// was fixed by F2171; discarding it is the remaining case.)
#[test]
fn discarded_dynsym_leaves_rela_dyn_unlinked() {
    if !available("clang") || !available("llvm-readelf") || !available("llvm-objcopy") {
        eprintln!("skipping: clang, llvm-readelf or llvm-objcopy missing");
        return;
    }
    let t = TestDir::new();
    clang(&t, "aarch64-linux-gnu", "head.s", ARM64_HEAD, &[]);
    for personality in ["ld", "ld.lld"] {
        let out = format!("vmlinux-{personality}");
        let image = link(
            &t,
            personality,
            ARM64_VMLINUX_LDS,
            &["--no-undefined", "-X", "-z", "norelro", "-shared", "-Bsymbolic", "--no-apply-dynamic-relocs", "head.o"],
            &out,
        );
        let (sections, _) = llvm_readelf(&["-SW"], &image);
        let rela = sections.lines().find(|line| line.contains(" .rela.dyn ")).expect("a .rela.dyn section");
        let fields: Vec<&str> = rela[rela.find(']').unwrap() + 1..].split_whitespace().collect();
        let link_field = fields[fields.len() - 3];
        let objcopy =
            Command::new("llvm-objcopy").args(["-O", "binary"]).arg(&image).arg(t.path("Image")).output().unwrap();
        assert!(
            link_field == "0" && objcopy.status.success(),
            "{personality}: .rela.dyn sh_link {link_field} (GNU ld and LLD: 0); llvm-objcopy -O binary: {}\n{rela}",
            String::from_utf8_lossy(&objcopy.stderr)
        );
    }
}

/// An STM32CubeIDE-style flash/RAM script, trimmed.
const FIRMWARE_LDS: &str = r#"
ENTRY(Reset_Handler)
MEMORY
{
  RAM    (xrw)    : ORIGIN = 0x20000000,   LENGTH = 128K
  FLASH    (rx)    : ORIGIN = 0x8000000,   LENGTH = 1024K
}
_estack = ORIGIN(RAM) + LENGTH(RAM);
SECTIONS
{
  .isr_vector : { . = ALIGN(4); KEEP(*(.isr_vector)) . = ALIGN(4); } >FLASH
  .text : { . = ALIGN(4); *(.text) *(.text*) . = ALIGN(4); _etext = .; } >FLASH
  .rodata : { . = ALIGN(4); *(.rodata) *(.rodata*) . = ALIGN(4); } >FLASH
  _sidata = LOADADDR(.data);
  .data : { . = ALIGN(4); _sdata = .; *(.data) *(.data*) . = ALIGN(4); _edata = .; } >RAM AT> FLASH
  .bss : { _sbss = .; *(.bss) *(.bss*) *(COMMON) . = ALIGN(4); _ebss = .; } >RAM
}
"#;

const FIRMWARE_C: &str = "extern unsigned _estack;\nint counter = 3;\nint zeroed[8];\n\
     const char banner[] = \"fw\";\n\
     void Reset_Handler(void) { zeroed[1] = counter + banner[0]; for (;;) {} }\n\
     __attribute__((section(\".isr_vector\"), used)) static void *const vectors[] = { &_estack, Reset_Handler };\n";

/// Severity: wrong-output. Input: real-script:STM32CubeIDE `STM32F407VGTX_FLASH.ld`
/// (trimmed), compiler-generated objects; map consumers: Mbed OS
/// `tools/memap.py`, ESP-IDF `idf_size.py`, STM32CubeIDE's Build Analyzer.
///
/// GNU ld's `-Map` opens with "Memory Configuration" (one row per `MEMORY`
/// region) and "Linker script and memory map" (output sections, then each
/// input section as ` .text.f  0xADDR  0xSIZE file.o`), which firmware size
/// tools parse (Mbed memap.py, ESP-IDF idf_size.py, CubeIDE Build Analyzer).
/// bald as `ld` writes a format of its own (an archive-member table, then a
/// `SECTION VMA SIZE` table and a symbol list) without those headings, so
/// memap.py stops at the missing "Linker script and memory map" line and
/// reports no sizes. (The ld.lld-format map is covered by
/// audit6_lld::lld_map_file_uses_lld_format.)
#[test]
fn gnu_link_map_uses_gnu_format() {
    if !available("clang") {
        eprintln!("skipping: clang missing");
        return;
    }
    let t = TestDir::new();
    clang(
        &t,
        "thumbv7em-none-eabi",
        "main.c",
        FIRMWARE_C,
        &["-mcpu=cortex-m4", "-O2", "-ffunction-sections", "-fdata-sections", "-fno-unwind-tables"],
    );
    link(&t, "ld", FIRMWARE_LDS, &["--gc-sections", "-Map", "gnu.map", "main.o"], "fw-gnu.elf");
    let gnu = std::fs::read_to_string(t.path("gnu.map")).unwrap();
    assert!(
        gnu.contains("\nMemory Configuration\n") && gnu.contains("\nLinker script and memory map\n"),
        "bald as ld: the map lacks GNU ld's \"Memory Configuration\" / \"Linker script and memory map\" sections:\n{gnu}"
    );
}

/// GNU ld lists a Thumb function's code address; LLD lists its callable
/// pointer. An ordinary object at an odd address keeps that address in both.
#[test]
fn link_maps_preserve_thumb_function_and_data_values() {
    if !available("clang") {
        eprintln!("skipping: clang missing");
        return;
    }
    let t = TestDir::new();
    clang(
        &t,
        "thumbv7em-none-eabi",
        "thumb-map.s",
        ".syntax unified\n.thumb\n.section .text,\"ax\",%progbits\n\
         .globl thumb_function\n.type thumb_function,%function\n.thumb_func\n\
         thumb_function: bx lr\n.size thumb_function, .-thumb_function\n\
         .section .data,\"aw\",%progbits\n.byte 0\n.globl odd_object\n\
         .type odd_object,%object\nodd_object: .byte 7\n.size odd_object, .-odd_object\n",
        &["-mcpu=cortex-m4"],
    );
    let script = "SECTIONS { . = 0x10000; .text : { *(.text*) } . = 0x20000; .data : { *(.data*) } }";
    for (personality, function) in [("ld", 0x10000), ("ld.lld", 0x10001)] {
        let map_name = format!("thumb-{personality}.map");
        link(
            &t,
            personality,
            script,
            &["-e", "thumb_function", "-Map", &map_name, "thumb-map.o"],
            &format!("thumb-{personality}.elf"),
        );
        let map = std::fs::read_to_string(t.path(&map_name)).unwrap();
        let symbol = |name: &str| {
            let line = map.lines().find(|line| line.split_whitespace().last() == Some(name)).expect(name);
            let value = line.split_whitespace().next().unwrap();
            u64::from_str_radix(value.strip_prefix("0x").unwrap_or(value), 16).unwrap()
        };
        assert_eq!(symbol("thumb_function"), function, "{personality}: {map}");
        assert_eq!(symbol("odd_object"), 0x20001, "{personality}: {map}");
    }
}

/// picolibc's `picolibc.ld` shape (trimmed): a `PHDRS` command naming the
/// flash and RAM loads.
const PICOLIBC_LDS: &str = r#"
ENTRY(_start)
MEMORY
{
	flash (rx!w) : ORIGIN = 0x20000000, LENGTH = 0x00200000
	ram (w!rx) : ORIGIN = 0x80000000, LENGTH = 0x00200000
}
PHDRS
{
	text PT_LOAD;
	ram_init PT_LOAD;
	ram PT_LOAD;
}
SECTIONS
{
	.text : { *(.text.init.enter) *(.text .text.*) *(.rodata .rodata.*) } >flash AT>flash :text
	.data : { *(.data .data.*) PROVIDE( __global_pointer$ = . + 2K ); *(.sdata .sdata.*) } >ram AT>flash :ram_init
	.bss (NOLOAD) : { *(.sbss*) *(.bss .bss.*) *(COMMON) . = ALIGN(8); __bss_end = .; } >ram AT>ram :ram
	.comment 0 : { *(.comment) }
	.riscv.attributes 0 : { KEEP(*(.riscv.attributes)) }
}
"#;

const RISCV_START: &str = ".attribute arch, \"rv64i2p1_m2p0_a2p1_c2p0\"\n\t.section .text.init.enter,\"ax\"\n\
     \t.globl _start\n_start:\n\tlla a0, counter\n\tlw a1, 0(a0)\n\tj _start\n\
     \t.data\n\t.globl counter\ncounter:\t.word 1\n";

/// `(p_offset, p_filesz)` of the PT_RISCV_ATTRIBUTES header and
/// `(sh_offset, sh_size)` of `.riscv.attributes`.
fn riscv_attributes(image: &Path) -> ((u64, u64), (u64, u64)) {
    let hex = |field: &str| u64::from_str_radix(field.trim_start_matches("0x"), 16).unwrap();
    let (headers, _) = llvm_readelf(&["-lW"], image);
    let header = headers
        .lines()
        .map(|line| line.split_whitespace().collect::<Vec<_>>())
        .find(|fields| fields.first().is_some_and(|kind| kind.contains("ATTRIBUTES")))
        .expect("a PT_RISCV_ATTRIBUTES header");
    let (sections, _) = llvm_readelf(&["-SW"], image);
    let section = sections.lines().find(|line| line.contains(" .riscv.attributes ")).expect(".riscv.attributes");
    let fields: Vec<&str> = section[section.find(']').unwrap() + 1..].split_whitespace().collect();
    ((hex(header[1]), hex(header[4])), (hex(fields[3]), hex(fields[4])))
}

/// Severity: wrong-output. Input: real-script:picolibc `picolibc.ld`
/// (RISC-V, `PHDRS` command), realistic-asm.
///
/// With a `PHDRS` command GNU ld 2.44 and LLD 23 still add
/// PT_RISCV_ATTRIBUTES (F776's rule), and it describes the
/// `.riscv.attributes` section: `p_offset`/`p_filesz` are that section's
/// file offset and size. F776's repair made bald add the header in both
/// personalities, but with `p_offset` 0: the segment covers the ELF header
/// (`7f 45 4c 46 ...`) instead of the attributes (`'A'`, then the
/// `riscv` vendor block), so a reader of the program header, the psABI's
/// way to find the attributes once sections are stripped, reads garbage,
/// and `readelf -l` maps no section to it; `strip`/`objcopy` carry the bad
/// header along. Without `PHDRS` bald writes the right offset.
#[test]
fn phdrs_riscv_attributes_header_covers_the_attributes_section() {
    if !available("clang") || !available("llvm-readelf") {
        eprintln!("skipping: clang or llvm-readelf missing");
        return;
    }
    let t = TestDir::new();
    clang(&t, "riscv64-unknown-elf", "crt0.s", RISCV_START, &["-march=rv64imac", "-mno-relax"]);
    for personality in ["ld", "ld.lld"] {
        let image = link(&t, personality, PICOLIBC_LDS, &["crt0.o"], &format!("hello-{personality}.elf"));
        let (header, section) = riscv_attributes(&image);
        assert_eq!(
            header, section,
            "{personality}: PT_RISCV_ATTRIBUTES (offset, size) does not describe .riscv.attributes (offset, size)"
        );
    }
}
