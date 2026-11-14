#![cfg(target_os = "linux")]
//! Round-39 audit of ld.lld-personality linker scripts for bare-metal and
//! firmware images (OpenSBI/U-Boot/Cortex-M SDK-style `SECTIONS`), found by
//! a script fuzzer that mutates realistic base scripts and compares section,
//! segment and symbol addresses with LLD 23.1.1, then reduced to small C
//! programs run as static Linux executables under qemu-user.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::Command;

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit39-lldscript-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// `dir/bin/ld.lld`, a symlink to bald (selects the ld.lld personality).
fn bald_lld(dir: &Path) -> PathBuf {
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let link = bin.join("ld.lld");
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    link
}

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

/// Compiles freestanding C `source` for `target` with clang into `dir/name.o`.
fn clang(dir: &Path, target: &str, name: &str, source: &str) -> PathBuf {
    let src = dir.join(format!("{name}.c"));
    std::fs::write(&src, source).unwrap();
    let obj = dir.join(format!("{name}.o"));
    let out = Command::new("clang")
        .arg(format!("--target={target}"))
        // The orphan-ranking fixture needs small-data sections regardless of
        // the compiler release's default threshold.
        .args(target.starts_with("riscv").then_some("-msmall-data-limit=8"))
        .args(["-O2", "-ffreestanding", "-fno-pic", "-fno-asynchronous-unwind-tables", "-c"])
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .output()
        .unwrap();
    assert!(out.status.success(), "clang: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

/// Links `obj` with bald as `ld.lld -T script`.
fn link(dir: &Path, script: &str, obj: &Path, out: &str) -> PathBuf {
    let script_path = dir.join(format!("{out}.ld"));
    std::fs::write(&script_path, script).unwrap();
    let exe = dir.join(out);
    let result = Command::new(bald_lld(dir))
        .current_dir(dir)
        .env("BALD_CACHE", "0")
        .arg("-T")
        .arg(&script_path)
        .arg(obj)
        .arg("-o")
        .arg(&exe)
        .output()
        .unwrap();
    assert!(result.status.success(), "bald ld.lld: {}", String::from_utf8_lossy(&result.stderr));
    exe
}

/// `(address, flags)` of section `name` from `llvm-readelf -SW`.
fn section(image: &Path, name: &str) -> Option<(u64, String)> {
    let out = Command::new("llvm-readelf").arg("-SW").arg(image).output().unwrap();
    String::from_utf8_lossy(&out.stdout).lines().find_map(|line| {
        let rest = line.trim_start().strip_prefix('[')?.split_once(']')?.1;
        let fields: Vec<&str> = rest.split_whitespace().collect();
        (fields.first() == Some(&name)).then(|| {
            let flags = if fields.len() >= 10 { fields[6].to_owned() } else { String::new() };
            (u64::from_str_radix(fields[2], 16).unwrap(), flags)
        })
    })
}

/// Value of symbol `name` from `llvm-nm`.
fn symbol(image: &Path, name: &str) -> Option<u64> {
    let out = Command::new("llvm-nm").arg(image).output().unwrap();
    String::from_utf8_lossy(&out.stdout).lines().find_map(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        (fields.len() == 3 && fields[2] == name).then(|| u64::from_str_radix(fields[0], 16).unwrap())
    })
}

fn run(qemu: &str, exe: &Path) -> Option<i32> {
    Command::new(qemu).arg(exe).output().unwrap().status.code()
}

/// Severity: runtime. Input: compiler-generated + real-script:hand-written
/// RISC-V firmware/newlib-style script (`.data`, `.bss`, then
/// `_end = .; PROVIDE(end = .);` for the heap).
/// Rule: LLD ranks RISC-V `.sbss` before every other NOBITS section
/// (`getSectionRank`: `.sdata` and NOBITS sections other than `.sbss` get
/// the extra low bit, "to make GP relaxation more profitable and match GNU
/// ld"), so an orphan `.sbss` (gcc/clang put small zero-initialized
/// variables there; the script names only `*(.bss .bss.*)`) is placed after
/// `.sdata` and before `.bss`, below `_end`. LLD 23.1.1 (and 18) link the
/// program below with `ready` at 0x11004, `_end` 0x11010, and it exits 0.
/// bald ranks `.sbss` like `.bss` and appends it after `.bss`, past the
/// `_end = .` that follows: `ready` is at 0x11010 == `_end`, so the first
/// heap allocation (here 16 bytes written at `end`) overwrites the
/// variable and the program exits 90.
/// Offender: ld.lld orphan rank (`crates/bald-layout-script-orphans/src/overwrite.rs`
/// `rank`), which lacks LLD's RISC-V small-data bit.
#[test]
fn lld_riscv_orphan_sbss_is_placed_before_bss_and_below_end() {
    if !have("clang") || !have("llvm-nm") {
        eprintln!("skipping: clang/llvm-nm missing");
        return;
    }
    let dir = scratch("sbss");
    let obj = clang(
        &dir,
        "riscv64-linux-gnu",
        "heap",
        "int ready;\nint counter = 7;\nlong table[8] = {1, 2, 3};\nchar buf[64];\nextern char end[];\n\
         static void sys_exit(long code) {\n\
         \x20   register long a0 __asm__(\"a0\") = code;\n\
         \x20   register long a7 __asm__(\"a7\") = 93;\n\
         \x20   __asm__ volatile(\"ecall\" : : \"r\"(a0), \"r\"(a7));\n\
         \x20   for (;;) {}\n}\n\
         void _start(void) {\n\
         \x20   volatile char *heap = end;\n\
         \x20   for (int i = 0; i < 16; i++) heap[i] = 0x5a;\n\
         \x20   sys_exit(ready + counter - 7);\n}\n",
    );
    let script = "OUTPUT_ARCH(riscv)\nENTRY(_start)\nSECTIONS\n{\n  . = 0x10000;\n\
        \x20 .text : { *(.text .text.*) }\n  .rodata : { *(.rodata .rodata.*) }\n\
        \x20 . = ALIGN(0x1000);\n  .data : { *(.data .data.*) }\n\
        \x20 .bss : { __bss_start = .; *(.bss .bss.*) *(COMMON) __bss_end = .; }\n\
        \x20 . = ALIGN(16);\n  _end = .;\n  PROVIDE(end = .);\n}\n";
    let exe = link(&dir, script, &obj, "fw");
    let (sbss, _) = section(&exe, ".sbss").expect(".sbss");
    let (bss, _) = section(&exe, ".bss").expect(".bss");
    let end = symbol(&exe, "_end").unwrap();
    assert!(
        sbss < bss && sbss < end,
        "LLD places the orphan .sbss before .bss and below _end: .sbss {sbss:#x}, .bss {bss:#x}, _end {end:#x}"
    );
    if have("qemu-riscv64-static") {
        assert_eq!(run("qemu-riscv64-static", &exe), Some(0), "the heap at `end` must not overlap `ready`");
    }
}

/// Severity: runtime. Input: compiler-generated + real-script:OpenSBI
/// fw_base.ldS-style `.bss : { PROVIDE(_bss_start = .); *(.sbss) *(.bss)
/// *(.bss.*) . = ALIGN(8); PROVIDE(_bss_end = .); }` (no `*(COMMON)`).
/// Rule: LLD keeps an output section whose description has assignments even
/// when no input matches it; it stays allocated (flags from the previous
/// section, `.bss` NOBITS) at the current address. LLD 23.1.1 (and 18) give
/// the program below (clang objects with initialized data but no
/// zero-initialized data, so no `.bss` input at all) `.bss` and the
/// following `.heap (NOLOAD)` at 0x10001004, `_sbss`/`_ebss` 0x10001004, a
/// RW PT_LOAD covering the heap, and it exits 0.
/// bald, when the empty `.bss` ends with a `. = ALIGN(n)` that does not
/// move `.` (and has no `*(COMMON)`), writes `.bss` as a non-allocated
/// section (flags `W`, address 0) and gives `.heap` the same flags: `_sbss`,
/// `_ebss` and `_heap_end` become 0, the heap is left out of the PT_LOAD,
/// and the start-up code that takes its heap from `_ebss` faults (SIGSEGV).
/// Any other name (`.bss2`, `.noinit`, `.sbss`) or `. += n` links as LLD.
/// The fuzzer hit it with `--gc-sections` removing every `.bss` input.
/// Offender: ld.lld-mode empty `.bss` description handling
/// (`crates/bald-layout-bin-script/src/lib.rs`, the `lld_bss` copy-relocation
/// stand-in, with `crates/bald-layout-script-flags`).
#[test]
fn lld_empty_bss_with_a_no_op_align_stays_allocated() {
    if !have("clang") || !have("llvm-nm") || !have("llvm-readelf") {
        eprintln!("skipping: clang/llvm tools missing");
        return;
    }
    let dir = scratch("emptybss");
    let obj = clang(
        &dir,
        "aarch64-linux-gnu",
        "h64",
        "extern char _sbss[], _ebss[], _heap_end[];\nint counter = 7;\n\
         static void sys_exit(long code) {\n\
         \x20   register long x0 __asm__(\"x0\") = code;\n\
         \x20   register long x8 __asm__(\"x8\") = 93;\n\
         \x20   __asm__ volatile(\"svc 0\" : : \"r\"(x0), \"r\"(x8));\n\
         \x20   for (;;) {}\n}\n\
         void _start(void) {\n\
         \x20   for (volatile char *p = _sbss; p < _ebss; p++) *p = 0;\n\
         \x20   volatile char *heap = _ebss;\n\
         \x20   for (int i = 0; i < 16; i++) heap[i] = (char)i;\n\
         \x20   sys_exit(heap[15] + counter - 22);\n}\n",
    );
    let script = "ENTRY(_start)\nSECTIONS\n{\n  . = 0x10000000;\n  .text : { *(.text .text.*) }\n\
        \x20 .rodata : { *(.rodata .rodata.*) }\n  . = ALIGN(0x1000);\n  .data : { *(.data .data.*) }\n\
        \x20 .bss :\n  {\n    _sbss = .;\n    *(.bss .bss.*)\n    . = ALIGN(4);\n    _ebss = .;\n  }\n\
        \x20 .heap (NOLOAD) : { . += 0x1000; _heap_end = .; }\n}\n";
    let exe = link(&dir, script, &obj, "fw");
    let (bss, flags) = section(&exe, ".bss").expect(".bss");
    assert!(flags.contains('A'), "LLD keeps the empty .bss allocated, got flags {flags:?} at {bss:#x}");
    assert_eq!(symbol(&exe, "_ebss"), Some(0x1000_1004), "LLD: _ebss follows .data");
    if have("qemu-aarch64-static") {
        assert_eq!(run("qemu-aarch64-static", &exe), Some(0), "the heap at _ebss must be mapped");
    }
}

/// Severity: wrong-output. Input: compiler-generated + realistic-script
/// (a bare-metal script that page-aligns its data with
/// `. = ALIGN(CONSTANT(MAXPAGESIZE))`, linked with `--nmagic` as Rust
/// embedded templates pass it to ld.lld, or with `-N`).
/// Rule: under `-n`/`--nmagic` and `-N`/`--omagic` LLD disables paging and
/// sets both page sizes to 1 (`getMaxPageSize`/`getCommonPageSize` return
/// 1), so `CONSTANT(MAXPAGESIZE)` and `CONSTANT(COMMONPAGESIZE)` are 1 in
/// the script. LLD 23.1.1 (and 18) put `.data` right after `.text`
/// (0x40000024, after the 0x12-byte `.text` at 0x40000010) and define `psz = csz = 1`.
/// bald keeps the target page sizes (0x10000 / 0x1000 on ARM, 0x1000 on
/// x86-64) in script expressions: `.data` moves to 0x40010000 and `psz` is
/// 0x10000, so the image's RAM layout (and a raw binary's size) differs
/// from LLD's, and a MEMORY region sized for LLD's layout can overflow.
/// bald's default layout under `-n`/`-N` (no script) already matches LLD.
/// Offender: ld.lld-mode script `CONSTANT()` evaluation / page-size
/// configuration under nmagic/omagic (bald-script expression context).
#[test]
fn lld_nmagic_script_page_size_constants_are_one() {
    if !have("clang") || !have("llvm-nm") || !have("llvm-readelf") {
        eprintln!("skipping: clang/llvm tools missing");
        return;
    }
    let dir = scratch("nmagic");
    let obj = clang(
        &dir,
        "thumbv7em-none-eabi",
        "fw",
        "int counter = 5;\nvoid Reset_Handler(void) { counter++; for (;;) {} }\n",
    );
    let script = "ENTRY(Reset_Handler)\nSECTIONS\n{\n  . = 0x40000000;\n  .text : { *(.text .text.*) }\n\
        \x20 . = ALIGN(CONSTANT(MAXPAGESIZE));\n  .data : { *(.data .data.*) }\n\
        \x20 psz = CONSTANT(MAXPAGESIZE);\n  csz = CONSTANT(COMMONPAGESIZE);\n}\n";
    std::fs::write(dir.join("fw.ld"), script).unwrap();
    for magic in ["--nmagic", "-N"] {
        let exe = dir.join(format!("fw{magic}"));
        let result = Command::new(bald_lld(&dir))
            .current_dir(&dir)
            .env("BALD_CACHE", "0")
            .args(["-T", "fw.ld"])
            .arg(&obj)
            .arg(magic)
            .arg("-o")
            .arg(&exe)
            .output()
            .unwrap();
        assert!(result.status.success(), "bald ld.lld {magic}: {}", String::from_utf8_lossy(&result.stderr));
        assert_eq!(symbol(&exe, "psz"), Some(1), "{magic}: LLD's CONSTANT(MAXPAGESIZE) is 1");
        assert_eq!(symbol(&exe, "csz"), Some(1), "{magic}: LLD's CONSTANT(COMMONPAGESIZE) is 1");
        let text = section(&exe, ".text").unwrap().0;
        let data = section(&exe, ".data").unwrap().0;
        assert!(data < text + 0x100, "{magic}: LLD places .data right after .text: .text {text:#x}, .data {data:#x}");
    }
}
