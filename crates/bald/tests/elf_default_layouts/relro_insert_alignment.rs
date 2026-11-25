#![cfg(target_os = "linux")]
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

fn bald_bin(dir: &Path) -> PathBuf {
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let link = bin.join("ld");
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    bin
}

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

/// GNU ld 2.44 links `SECTIONS { .hooks : { __hooks_start = .; KEEP(*(.hooks))
/// . = ALIGN(16); QUAD(0) } } INSERT BEFORE .data;` into a PIE (lazy or `-z
/// now`) on x86-64, AArch64 and RISC-V 64: the inserted section joins the RELRO
/// region and the program prints `h1 h2`. Same failure for `LONG(7) . =
/// ALIGN(64); ...` and for `INSERT AFTER .data.rel.ro`, `BEFORE .got`, `BEFORE
/// .dynamic`, `AFTER .init_array`.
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

/// GNU ld 2.44 removes the empty `.image_end` output section and its marker
/// keeps the address `.` had there, the end of `.bss`: with `SECTIONS {
/// .image_end : { KEEP(*(.image_end)) } } INSERT AFTER .bss;` the program
/// prints `marker_minus_end=0` (x86-64, AArch64, RISC-V 64; `-no-pie`, `-pie`,
/// `-static`). The same section in a full `-T` copy of the built-in script, and
/// the same fragment with a `.bss` that fits in the page, are right.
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

/// GNU ld 2.44 (x86-64, AArch64) unloads an `--as-needed` shared library that
/// satisfies no regular reference (Ubuntu's GCC passes `--as-needed`), so its
/// definitions do not count for a later script's `DEFINED`: `gcc main.c -lplat
/// hooks.ld -lgeneric` (only `libplat.so` defines `board_init`) evaluates
/// `DEFINED(board_init)` false, extracts `generic_init` from `libgeneric.a`,
/// and the program prints `generic_init`. The mirror case `x =
/// DEFINED(board_init) ? generic_init : 0;` makes bald extract `generic.o` (its
/// code and constructors join the image) where GNU ld does not. With
/// `--no-as-needed` both linkers take the shared definition.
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
