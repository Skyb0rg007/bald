#![cfg(target_os = "linux")]
//! Round-38 audit of GNU linker-script semantics after the round-37 repairs
//! (INSERT alignment policy for GNU RELRO layouts, empty explicitly placed
//! output sections, PROVIDE activation facts): C programs linked through
//! `gcc -B<bald>` with small project-style scripts, compared with GNU ld 2.44.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::Command;

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit38-script-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

/// A directory holding an `ld` symlink to bald (GNU personality) for `-B`.
fn bald_bin(dir: &Path) -> PathBuf {
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let link = bin.join("ld");
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    bin
}

/// Links `args` with `cc -B<bald>`; returns stderr on failure.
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

/// Severity: rejection. Input: real-script (a project `INSERT BEFORE .data`
/// fragment for a NULL-terminated hook table whose terminator is aligned
/// after the collected entries) with compiler-generated C.
/// Rule: GNU ld 2.44 links
/// `SECTIONS { .hooks : { __hooks_start = .; KEEP(*(.hooks)) . = ALIGN(16); QUAD(0) } } INSERT BEFORE .data;`
/// into a PIE (lazy or `-z now`) on x86-64, AArch64 and RISC-V 64: the
/// inserted section joins the RELRO region and the program prints `h1 h2`.
/// bald refuses every one of them with "INSERT addresses and program headers
/// do not settle" (fine with `-no-pie`, with `-z norelro`, and with the
/// `ALIGN` first in the body). The SCRIPTRUN-05 repair widened only a
/// *leading* body `ALIGN` for backwards RELRO packing; an `ALIGN` after the
/// inputs (or after any data) still makes the section's size depend on its
/// address and the backwards packing oscillates. Same failure for
/// `LONG(7) . = ALIGN(64); ...` and for `INSERT AFTER .data.rel.ro`,
/// `BEFORE .got`, `BEFORE .dynamic`, `AFTER .init_array`.
/// Likely crate: `crates/bald-layout-assign-addresses/src/insert.rs`
/// (`packing_alignments` stops at the first non-`ALIGN` item).
#[test]
fn gnu_relro_insert_with_an_align_after_its_inputs_settles() {
    let source = r#"#include <stdio.h>
typedef void (*hook)(void);
static void h1(void) { puts("h1"); }
static void h2(void) { puts("h2"); }
__attribute__((section(".hooks"), used)) static hook a1 = h1;
__attribute__((section(".hooks"), used)) static hook a2 = h2;
extern hook __hooks_start[];
int main(void) { for (hook *p = __hooks_start; *p; p++) (*p)(); return 0; }
"#;
    let script =
        "SECTIONS { .hooks : { __hooks_start = .; KEEP(*(.hooks)) . = ALIGN(16); QUAD(0) } } INSERT BEFORE .data;\n";
    let mut failures = Vec::new();
    let mut ran = 0;
    for (cc, runner) in [
        ("gcc", vec![]),
        ("aarch64-linux-gnu-gcc", vec!["qemu-aarch64-static", "-L", "/usr/aarch64-linux-gnu"]),
        ("riscv64-linux-gnu-gcc", vec!["qemu-riscv64-static", "-L", "/usr/riscv64-linux-gnu"]),
    ] {
        if !have(cc) || runner.first().is_some_and(|q| !have(q)) {
            eprintln!("skipping {cc}: toolchain or qemu missing");
            continue;
        }
        let dir = scratch(&format!("hooks-{cc}"));
        std::fs::write(dir.join("t.c"), source).unwrap();
        std::fs::write(dir.join("h.ld"), script).unwrap();
        for mode in [&["-pie"][..], &["-pie", "-Wl,-z,now"]] {
            ran += 1;
            let mut args = vec!["t.c"];
            args.extend_from_slice(mode);
            args.push("-Wl,-T,h.ld");
            match cc_link(&dir, cc, &args, "prog") {
                Err(err) => failures.push(format!("{cc} {mode:?}: GNU ld 2.44 links this; bald: {}", err.trim())),
                Ok(()) => {
                    let got = run(&dir, &runner, "prog");
                    if got != (Some(0), "h1\nh2\n".to_owned()) {
                        failures.push(format!("{cc} {mode:?}: GNU ld 2.44's program prints h1 h2; bald's: {got:?}"));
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

/// Severity: wrong-output. Input: real-script (a project `INSERT AFTER .bss`
/// fragment collecting an end-of-image marker, `char image_end[0]` in its
/// own section) with compiler-generated C.
/// Rule: GNU ld 2.44 removes the empty `.image_end` output section and its
/// marker keeps the address `.` had there, the end of `.bss`: with
/// `SECTIONS { .image_end : { KEEP(*(.image_end)) } } INSERT AFTER .bss;`
/// the program prints `marker_minus_end=0` (x86-64, AArch64, RISC-V 64;
/// `-no-pie`, `-pie`, `-static`). bald also drops the section, but when
/// `.bss` reaches past the page that holds the end of the file image it
/// places the marker at the start of a new page (and emits an extra empty
/// RW `PT_LOAD` there): `marker_minus_end=4032` on x86-64, 65536 on
/// AArch64, 4096 on RISC-V. The same section in a full `-T` copy of the
/// built-in script, and the same fragment with a `.bss` that fits in the
/// page, are right. Distinct from the open
/// audit37_misc::gnu_insert_of_an_empty_aligned_label_section_does_not_move_bss
/// (there `.bss` moves; here `.bss` and `_end` stay put and only the empty
/// section is given a fresh segment).
/// Consequence: code using the marker as the end of the loaded image
/// (heap start, image size) is off by up to a page.
/// Likely crate: GNU INSERT layout of removed empty outputs
/// (`crates/bald-layout-assign-addresses/src/insert.rs`; the
/// `place_empty_starts`/`omit_empty_loads` treatment is only applied to the
/// default layout).
#[test]
fn gnu_insert_after_bss_of_an_empty_marker_section_keeps_the_marker_at_the_end_of_bss() {
    let source = r#"#include <stdio.h>
#include <stdint.h>
__attribute__((section(".image_end"), used)) char image_end[0];
extern char _end[];
static char buffer[65536];
int main(void) {
    buffer[1] = 1;
    printf("marker_minus_end=%ld\n", (long)((uintptr_t)image_end - (uintptr_t)_end));
    return 0;
}
"#;
    let script = "SECTIONS { .image_end : { KEEP(*(.image_end)) } } INSERT AFTER .bss;\n";
    let mut failures = Vec::new();
    let mut ran = 0;
    for (cc, runner) in [
        ("gcc", vec![]),
        ("aarch64-linux-gnu-gcc", vec!["qemu-aarch64-static", "-L", "/usr/aarch64-linux-gnu"]),
        ("riscv64-linux-gnu-gcc", vec!["qemu-riscv64-static", "-L", "/usr/riscv64-linux-gnu"]),
    ] {
        if !have(cc) || runner.first().is_some_and(|q| !have(q)) {
            eprintln!("skipping {cc}: toolchain or qemu missing");
            continue;
        }
        let dir = scratch(&format!("end-{cc}"));
        std::fs::write(dir.join("e.c"), source).unwrap();
        std::fs::write(dir.join("ie.ld"), script).unwrap();
        for mode in ["-no-pie", "-static"] {
            ran += 1;
            match cc_link(&dir, cc, &["e.c", mode, "-Wl,-T,ie.ld"], "prog") {
                Err(err) => failures.push(format!("{cc} {mode}: bald refused: {}", err.trim())),
                Ok(()) => {
                    let got = run(&dir, &runner, "prog");
                    if got != (Some(0), "marker_minus_end=0\n".to_owned()) {
                        failures.push(format!("{cc} {mode}: GNU ld 2.44 prints marker_minus_end=0; bald: {got:?}"));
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

fn compile(dir: &Path, args: &[&str]) {
    let out = Command::new("gcc").current_dir(dir).args(args).output().unwrap();
    assert!(out.status.success(), "gcc {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

/// Severity: rejection (and wrong-output: an extra archive member).
/// Input: real-script (an implicit script choosing a board hook with the
/// usual `platform_hook = DEFINED(board_init) ? board_init : generic_init;`
/// default) with compiler-generated C; scrfz36 seed 520012, reduced.
/// Rule: GNU ld 2.44 (x86-64, AArch64) unloads an `--as-needed` shared
/// library that satisfies no regular reference (Ubuntu's GCC passes
/// `--as-needed`), so its definitions do not count for a later script's
/// `DEFINED`: `gcc main.c -lplat hooks.ld -lgeneric` (only `libplat.so`
/// defines `board_init`) evaluates `DEFINED(board_init)` false, extracts
/// `generic_init` from `libgeneric.a`, and the program prints
/// `generic_init`. bald's final evaluation agrees that `DEFINED` is false,
/// but its archive demand phase counted the shared definition as defined and
/// did not ask for `generic_init`, so the link fails with "undefined symbol
/// `generic_init` in a script expression". The mirror case
/// `x = DEFINED(board_init) ? generic_init : 0;` makes bald extract
/// `generic.o` (its code and constructors join the image) where GNU ld does
/// not. With `--no-as-needed` both linkers take the shared definition.
/// Likely crate: GNU script archive demand
/// (`crates/bald-resolve-extract-expressions`, `DEFINED` of a symbol defined
/// only by a still-unneeded `--as-needed` DSO).
#[test]
fn gnu_defined_of_a_symbol_only_an_unneeded_as_needed_library_defines_is_false_for_archive_demand() {
    if !have("gcc") || !have("ar") {
        eprintln!("skipping: gcc/ar missing");
        return;
    }
    let dir = scratch("asneeded-defined");
    std::fs::write(dir.join("plat.c"), "void board_init(void) {}\n").unwrap();
    std::fs::write(
        dir.join("generic.c"),
        "#include <stdio.h>\nvoid generic_init(void) { puts(\"generic_init\"); }\n\
         __attribute__((constructor)) static void ctor(void) { puts(\"generic ctor\"); }\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("main.c"),
        "extern void platform_hook(void);\nint main(void) { platform_hook(); return 0; }\n",
    )
    .unwrap();
    std::fs::write(dir.join("other.c"), "#include <stdio.h>\nint main(void) { puts(\"main\"); return 0; }\n").unwrap();
    std::fs::write(dir.join("hooks.ld"), "platform_hook = DEFINED(board_init) ? board_init : generic_init;\n").unwrap();
    std::fs::write(dir.join("mirror.ld"), "x = DEFINED(board_init) ? generic_init : 0;\n").unwrap();
    compile(&dir, &["-fPIC", "-shared", "plat.c", "-o", "libplat.so"]);
    compile(&dir, &["-c", "generic.c"]);
    let ar = Command::new("ar").current_dir(&dir).args(["rcs", "libgeneric.a", "generic.o"]).output().unwrap();
    assert!(ar.status.success());
    let mut failures = Vec::new();
    match cc_link(
        &dir,
        "gcc",
        &["-no-pie", "main.c", "-L.", "-Wl,--as-needed", "-lplat", "hooks.ld", "-lgeneric"],
        "hook",
    ) {
        Err(err) => failures.push(format!("GNU ld 2.44 links the hook default; bald: {}", err.trim())),
        Ok(()) => {
            let got = run(&dir, &[], "hook");
            if got != (Some(0), "generic ctor\ngeneric_init\n".to_owned()) {
                failures.push(format!("hook: GNU ld 2.44 prints generic ctor/generic_init; bald: {got:?}"));
            }
        }
    }
    match cc_link(
        &dir,
        "gcc",
        &["-no-pie", "other.c", "-L.", "-Wl,--as-needed", "-lplat", "mirror.ld", "-lgeneric"],
        "mirror",
    ) {
        Err(err) => failures.push(format!("mirror: GNU ld 2.44 links; bald: {}", err.trim())),
        Ok(()) => {
            let got = run(&dir, &[], "mirror");
            if got != (Some(0), "main\n".to_owned()) {
                failures.push(format!("mirror: GNU ld 2.44 does not extract generic.o (prints main); bald: {got:?}"));
            }
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    assert!(failures.is_empty(), "{failures:#?}");
}
