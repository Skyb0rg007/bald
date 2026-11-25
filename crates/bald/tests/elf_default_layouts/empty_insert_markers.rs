#![cfg(target_os = "linux")]
//! Round-42 audit of the linker-script layout repairs in 9f7ca78de (GNU
//! empty INSERT markers, RELRO INSERT alignment, RISC-V orphan ranks,
//! nmagic page constants): C programs linked through `gcc -B<bald>` and
//! freestanding clang objects linked as `ld.lld -T`, compared with GNU ld
//! 2.44 and LLD 23.1.1.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::Command;

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit42-script-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

/// A directory holding `ld` and `ld.lld` symlinks to bald.
fn bald_bin(dir: &Path) -> PathBuf {
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    for name in ["ld", "ld.lld"] {
        let link = bin.join(name);
        if !link.exists() {
            std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
        }
    }
    bin
}

/// Links `args` with `cc -B<bald>` (GNU personality); returns stderr on failure.
fn cc_link(dir: &Path, cc: &str, args: &[&str], out: &str) -> Result<(), String> {
    let bin = bald_bin(dir);
    let result = Command::new(cc)
        .current_dir(dir)
        .env("BALD_CACHE", "0")
        .arg(format!("-B{}", bin.display()))
        .args(args)
        .arg("-o")
        .arg(out)
        .output()
        .unwrap();
    if result.status.success() { Ok(()) } else { Err(String::from_utf8_lossy(&result.stderr).into_owned()) }
}

fn run(dir: &Path, runner: &[&str], exe: &str) -> (Option<i32>, String) {
    let mut command = match runner.split_first() {
        Some((first, rest)) => {
            let mut command = Command::new(first);
            command.args(rest).arg(dir.join(exe));
            command
        }
        None => Command::new(dir.join(exe)),
    };
    let output = command.current_dir(dir).output().unwrap();
    (output.status.code(), String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Value of symbol `name` from `llvm-nm`.
fn symbol(image: &Path, name: &str) -> Option<u64> {
    let out = Command::new("llvm-nm").arg(image).output().unwrap();
    String::from_utf8_lossy(&out.stdout).lines().find_map(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        (fields.len() == 3 && fields[2] == name).then(|| u64::from_str_radix(fields[0], 16).unwrap())
    })
}

/// Severity: wrong-output. Input: real-script (project `INSERT` fragments
/// collecting end-of-region markers, `char data_end[0]` / an aligned
/// `char image_end[0]` each in its own section) with compiler-generated C.
/// Rule: GNU ld 2.44 lays out a zero-size output section that an `INSERT`
/// fragment fills with a (zero-size) input like any other section: at the
/// location counter, aligned to its input's alignment, and `.` continues
/// from there. With
/// `SECTIONS { .data_end : { KEEP(*(.data_end)) } } INSERT AFTER .data;`
/// and `SECTIONS { .image_end : { KEEP(*(.image_end)) } } INSERT AFTER .bss;`
/// the program below prints `data_end-_edata=0 image_end-_end=0` (x86-64,
/// AArch64; `-no-pie` and `-pie`; also `-static` for the `.bss` marker, and
/// the `.data` marker without `KEEP`).
/// bald gives `data_end` the address of the next section (`.bss`, aligned
/// 32) instead of the end of `.data`: `data_end-_edata=5`; and it places
/// the 64-aligned `image_end` at its aligned address but leaves `.` (hence
/// `_end`) behind it: `image_end-_end=24` (56 on AArch64 `-no-pie`; with
/// `aligned(4096)` the marker lies ~4 KiB past `_end`, and after `.data` a
/// following `__bss_start` lags the same way). The same sections in a full
/// `-T` copy of the built-in script link as GNU ld does. The 9f7ca78de
/// repair (`empty_marker`) covers only an unaligned marker after `.bss`
/// (audit38_script::gnu_insert_after_bss_of_an_empty_marker_section_keeps_the_marker_at_the_end_of_bss).
/// Consequence: code that takes a marker as the end of `.data` or of the
/// image (data copy loops, heap start, image size checks against `_end`)
/// computes the wrong bounds.
/// Likely crate: GNU INSERT layout of zero-size outputs
/// (`crates/bald-layout-assign-addresses/src/insert.rs`,
/// `crates/bald-layout-insert-contract/src/lib.rs` `empty_marker`).
#[test]
fn gnu_insert_of_a_zero_size_marker_section_is_laid_out_at_the_location_counter() {
    let source = r#"#include <stdio.h>
#include <stdint.h>
__attribute__((section(".data_end"), used)) char data_end[0];
__attribute__((section(".image_end"), used, aligned(64))) char image_end[0];
extern char _edata[], _end[];
char tag[3] = "ab";
static char buffer[100] __attribute__((aligned(32)));
int main(void) {
    buffer[1] = tag[0];
    printf("data_end-_edata=%ld image_end-_end=%ld\n", (long)((uintptr_t)data_end - (uintptr_t)_edata),
           (long)((uintptr_t)image_end - (uintptr_t)_end));
    return 0;
}
"#;
    let script = "SECTIONS { .data_end : { KEEP(*(.data_end)) } } INSERT AFTER .data;\n\
                  SECTIONS { .image_end : { KEEP(*(.image_end)) } } INSERT AFTER .bss;\n";
    let mut failures = Vec::new();
    let mut ran = 0;
    for (cc, runner) in
        [("gcc", vec![]), ("aarch64-linux-gnu-gcc", vec!["qemu-aarch64-static", "-L", "/usr/aarch64-linux-gnu"])]
    {
        if !have(cc) || runner.first().is_some_and(|q| !have(q)) {
            eprintln!("skipping {cc}: toolchain or qemu missing");
            continue;
        }
        let dir = scratch(&format!("marker-{cc}"));
        std::fs::write(dir.join("m.c"), source).unwrap();
        std::fs::write(dir.join("m.ld"), script).unwrap();
        for mode in ["-no-pie", "-pie"] {
            ran += 1;
            match cc_link(&dir, cc, &["m.c", mode, "-Wl,-T,m.ld"], "prog") {
                Err(err) => failures.push(format!("{cc} {mode}: GNU ld 2.44 links this; bald: {}", err.trim())),
                Ok(()) => {
                    let got = run(&dir, &runner, "prog");
                    if got != (Some(0), "data_end-_edata=0 image_end-_end=0\n".to_owned()) {
                        failures.push(format!(
                            "{cc} {mode}: GNU ld 2.44 prints data_end-_edata=0 image_end-_end=0; bald: {got:?}"
                        ));
                    }
                }
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
    if ran == 0 {
        eprintln!("skipping: no toolchain");
        return;
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// Severity: wrong-output (runtime on the board: the heap overwrites
/// data). Input: compiler-generated (clang RISC-V puts every small global
/// in `.sdata`/`.sbss`) + real-script: a hand-written firmware script that
/// names only `.data` and `.bss` (`.bss : { __bss_start = .; *(.bss .bss.*)
/// . = ALIGN(16); __bss_end = .; }`, no `*(COMMON)`) and then defines
/// `_end = .; PROVIDE(end = .);` for the heap.
/// Rule: LLD places an orphan after its best-ranked anchor and puts it "at
/// the very end, past any other commands" only when no live output section
/// follows; a description kept alive only by its symbol assignments (an
/// input-less `.bss` here) still counts as following. For the program below
/// (no `.data`/`.bss` input at all) LLD 23.1.1 (and 18) put `.sdata` and
/// `.sbss` right after `.text`, before `.bss`: `counter` 0x1006c, `ready`
/// 0x10070, `end` 0x11000.
/// bald treats the input-less `.bss` as absent, takes the orphans for the
/// last sections and appends them after `_end = .`: `counter` lands at
/// 0x11000 == `end` and `ready` at 0x11004, so the first heap allocation
/// overwrites both. With `*(COMMON)` in the `.bss` description (which bald
/// does count as an anchor), with a real `.bss` input, or when the
/// description has no assignments (LLD removes it), bald matches LLD. The
/// same happens on x86-64/AArch64 with any orphan writable section.
/// Offender: ld.lld orphan placement "orphan is last" test
/// (`crates/bald-layout-script-orphans/src/overwrite.rs`, which looks for
/// later `anchor_rank` entries instead of later live descriptions).
#[test]
fn lld_orphan_small_data_is_not_moved_past_an_input_less_bss_kept_by_its_symbols() {
    if !have("clang") || !have("llvm-nm") {
        eprintln!("skipping: clang/llvm-nm missing");
        return;
    }
    let dir = scratch("orphan-sdata");
    std::fs::write(
        dir.join("fw.c"),
        "int ready;\nint counter = 7;\nextern char end[];\n\
         static void sys_exit(long code) {\n\
         \x20   register long a0 __asm__(\"a0\") = code;\n\
         \x20   register long a7 __asm__(\"a7\") = 93;\n\
         \x20   __asm__ volatile(\"ecall\" : : \"r\"(a0), \"r\"(a7));\n\
         \x20   for (;;) {}\n}\n\
         void _start(void) {\n\
         \x20   volatile char *heap = end;\n\
         \x20   for (int i = 0; i < 16; i++) heap[i] = 0x5a;\n\
         \x20   sys_exit(ready + counter - 7);\n}\n",
    )
    .unwrap();
    // Keep .bss input-less: these globals must be emitted into .sdata/.sbss
    // even on compiler releases that default to disabling small data.
    let out = Command::new("clang")
        .current_dir(&dir)
        .args([
            "--target=riscv64-linux-gnu",
            "-msmall-data-limit=8",
            "-O2",
            "-ffreestanding",
            "-fno-pic",
            "-fno-asynchronous-unwind-tables",
            "-c",
            "fw.c",
            "-o",
            "fw.o",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "clang: {}", String::from_utf8_lossy(&out.stderr));
    std::fs::write(
        dir.join("fw.ld"),
        "OUTPUT_ARCH(riscv)\nENTRY(_start)\nSECTIONS\n{\n  . = 0x10000;\n  .text : { *(.text .text.*) }\n\
         \x20 .rodata : { *(.rodata .rodata.*) }\n  . = ALIGN(0x1000);\n  .data : { *(.data .data.*) }\n\
         \x20 .bss : { __bss_start = .; *(.bss .bss.*) . = ALIGN(16); __bss_end = .; }\n\
         \x20 _end = .;\n  PROVIDE(end = .);\n}\n",
    )
    .unwrap();
    let ld = bald_bin(&dir).join("ld.lld");
    let result = Command::new(&ld)
        .current_dir(&dir)
        .env("BALD_CACHE", "0")
        .args(["-T", "fw.ld", "fw.o", "-o", "fw"])
        .output()
        .unwrap();
    assert!(result.status.success(), "bald ld.lld: {}", String::from_utf8_lossy(&result.stderr));
    let exe = dir.join("fw");
    let (end, counter, ready) = (symbol(&exe, "end"), symbol(&exe, "counter"), symbol(&exe, "ready"));
    let _ = std::fs::remove_dir_all(&dir);
    let (Some(end), Some(counter), Some(ready)) = (end, counter, ready) else {
        panic!("missing symbols: end={end:?} counter={counter:?} ready={ready:?}");
    };
    assert_eq!(end, 0x11000, "LLD: end follows the empty .bss at 0x11000");
    assert!(
        counter + 4 <= end && ready + 4 <= end,
        "LLD places the orphan .sdata/.sbss after .text, below end (counter 0x1006c, ready 0x10070, \
         end 0x11000); bald: counter {counter:#x}, ready {ready:#x}, end {end:#x}"
    );
}

/// Severity: wrong-output. Input: real-script (a project `INSERT AFTER .bss`
/// fragment collecting an end-of-image marker, `char image_end[0]` in its
/// own section) with compiler-generated C, linked by clang with
/// `-fuse-ld=lld`.
/// Rule: LLD keeps the zero-size `.image_end` output section after `.bss`
/// (in a PT_LOAD of its own, a page on from `.bss`) and defines `_end` as
/// the end of the last section of the last PT_LOAD, so `_end` is the
/// marker: LLD 23.1.1 (and 18) print `marker_minus_end=0` for the program
/// below (x86-64 `-no-pie`, `-pie`, `-static`; AArch64 the same).
/// bald's ld.lld personality also gives the marker its own page and PT_LOAD
/// (`image_end` 0x205000) but leaves `_end` at the end of `.bss`
/// (0x204080): `marker_minus_end=3968` (`-static`: 3464; AArch64 ~64 KiB).
/// A non-empty `.image_end` moves `_end` as in LLD. The GNU personality's
/// form of this case was repaired in 9f7ca78de (`empty_marker`, which is
/// GNU-only; audit38_script::gnu_insert_after_bss_of_an_empty_marker_section_keeps_the_marker_at_the_end_of_bss).
/// Consequence: code using the marker or `_end` as the end of the loaded
/// image (heap start, image size) disagrees by up to a page.
/// Likely crate: ld.lld `_end`/`end` definition over trailing zero-size
/// sections (`crates/bald-layout-assign-values`, linker-made image bounds).
#[test]
fn lld_insert_after_bss_of_an_empty_marker_section_ends_the_image_at_the_marker() {
    if !have("clang") {
        eprintln!("skipping: clang missing");
        return;
    }
    let source = r#"#include <stdio.h>
#include <stdint.h>
__attribute__((section(".image_end"), used)) char image_end[0];
extern char _end[];
static char buffer[64];
int main(void) {
    buffer[1] = 1;
    printf("marker_minus_end=%ld\n", (long)((uintptr_t)image_end - (uintptr_t)_end));
    return 0;
}
"#;
    let dir = scratch("lld-end");
    std::fs::write(dir.join("e.c"), source).unwrap();
    std::fs::write(dir.join("ie.ld"), "SECTIONS { .image_end : { KEEP(*(.image_end)) } } INSERT AFTER .bss;\n")
        .unwrap();
    let ld = bald_bin(&dir).join("ld.lld");
    let mut failures = Vec::new();
    for mode in ["-no-pie", "-pie", "-static"] {
        let out = Command::new("clang")
            .current_dir(&dir)
            .env("BALD_CACHE", "0")
            .arg("-fuse-ld=lld")
            .arg(format!("--ld-path={}", ld.display()))
            .args(["e.c", mode, "-Wl,-T,ie.ld", "-o", "prog"])
            .output()
            .unwrap();
        if !out.status.success() {
            failures.push(format!("{mode}: LLD links this; bald: {}", String::from_utf8_lossy(&out.stderr).trim()));
            continue;
        }
        let got = run(&dir, &[], "prog");
        if got != (Some(0), "marker_minus_end=0\n".to_owned()) {
            failures.push(format!("{mode}: LLD 23 prints marker_minus_end=0; bald: {got:?}"));
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    assert!(failures.is_empty(), "{failures:#?}");
}
