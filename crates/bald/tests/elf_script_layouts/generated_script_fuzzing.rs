#![cfg(target_os = "linux")]
//! Round-11 differential fuzzing of linker scripts: generated scripts in the
//! shape of GNU's default x86-64 script, a kernel `vmlinux.lds` and embedded
//! `MEMORY`/`AT>` scripts, linked from gcc/clang objects by bald and by GNU ld
//! 2.44 / LLD 23. Expected behaviour is GNU ld 2.44's (GNU personality).

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::elf_core::TestDir;

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|out| out.status.success())
}

fn x86_64_tools() -> bool {
    cfg!(target_arch = "x86_64") && have("gcc") && have("readelf") && have("nm")
}

fn run_ok(command: &mut Command, what: &str) -> Output {
    let out = command.output().unwrap_or_else(|error| panic!("run {what}: {error}"));
    assert!(out.status.success(), "{what} failed: {}", String::from_utf8_lossy(&out.stderr));
    out
}

fn write(t: &TestDir, name: &str, text: &str) -> PathBuf {
    let path = t.path(name);
    std::fs::write(&path, text).expect("write file");
    path
}

/// Compile `source` with gcc into `<name>.o`.
fn gcc_object(t: &TestDir, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let src = write(t, &format!("{name}.c"), source);
    let obj = t.path(&format!("{name}.o"));
    run_ok(Command::new("gcc").args(flags).arg("-c").arg(&src).arg("-o").arg(&obj), "gcc -c");
    obj
}

/// bald's GNU personality (an `ld` symlink), with `args`.
fn bald_gnu(t: &TestDir, args: &[&Path]) {
    let ld = t.path("ld");
    if !ld.exists() {
        std::os::unix::fs::symlink(bald_test_support_base::bald_executable(), &ld).expect("symlink bald");
    }
    run_ok(Command::new(&ld).env("BALD_CACHE", "0").args(args), "bald (GNU personality)");
}

fn stdout(command: &mut Command, what: &str) -> String {
    String::from_utf8_lossy(&run_ok(command, what).stdout).into_owned()
}

/// Severity: runtime. Input: compiler-generated (weak references to the
/// init-array bounds, as musl's static `__libc_start_init` makes them) with
/// a realistic hand-written replacing script.
///
/// GNU ld defines `__preinit_array_*`, `__init_array_*` and
/// `__fini_array_*` only through its default script's `PROVIDE_HIDDEN`
/// statements; a `-T` script that does not assign them leaves a weak
/// reference undefined (0), so start-up code guarded by
/// `if (__init_array_start)` runs no constructors (GNU ld 2.44: exit 0, no
/// such symbol in `nm`). bald's GNU personality defines all six itself
/// whenever something references them, even under a replacing script
/// (`__init_array_start` = the orphan `.init_array`, the absent
/// `__preinit_array_*`/`__fini_array_*` = the image base, non-null), so the
/// same program runs the constructor (exit 1) and every
/// `if (&__preinit_array_start)` test flips. Found by the round-11 script
/// fuzzer (every generated script without the bounds diverged at run time,
/// one crashed); bald-elf-reserved-symbols' `Policy::defines` treats the
/// bounds as linker-defined in GNU mode without the default script.
#[test]
fn gnu_replacing_script_leaves_unassigned_init_array_bounds_undefined() {
    if !x86_64_tools() {
        eprintln!("skipping: x86-64 gcc/readelf/nm not available");
        return;
    }
    let t = TestDir::new();
    let object = gcc_object(
        &t,
        "m",
        "extern void (*__init_array_start[])(void) __attribute__((weak));\n\
         extern void (*__init_array_end[])(void) __attribute__((weak));\n\
         static int ran;\n\
         static void ctor(void) { ran = 1; }\n\
         __attribute__((section(\".init_array\"), used)) static void (*ctor_ptr)(void) = ctor;\n\
         void _start(void) {\n\
             if (__init_array_start)\n\
                 for (void (**f)(void) = __init_array_start; f < __init_array_end; f++)\n\
                     (*f)();\n\
             __asm__ volatile(\"syscall\" ::\"a\"(60), \"D\"(ran) : \"rcx\", \"r11\", \"memory\");\n\
             for (;;) {}\n\
         }\n",
        &["-O1", "-ffreestanding", "-fno-pic", "-fno-stack-protector"],
    );
    let script = write(
        &t,
        "s.ld",
        "ENTRY(_start)\n\
         SECTIONS\n\
         {\n\
           . = 0x400000 + SIZEOF_HEADERS;\n\
           .text : { *(.text .text.*) }\n\
           .rodata : { *(.rodata .rodata.*) }\n\
           . = ALIGN(0x1000);\n\
           .data : { *(.data .data.*) }\n\
           .init_array : { KEEP(*(.init_array)) }\n\
           .bss : { *(.bss .bss.*) *(COMMON) }\n\
         }\n",
    );
    let exe = t.path("m");
    bald_gnu(&t, &[Path::new("-static"), Path::new("-T"), &script, &object, Path::new("-o"), &exe]);
    let symbols = stdout(Command::new("nm").arg(&exe), "nm");
    let status = Command::new(&exe).status().expect("run program");
    assert_eq!(
        status.code(),
        Some(0),
        "the constructor ran: bald defined the init-array bounds the script does not assign\n{symbols}"
    );
    assert!(
        !symbols.lines().any(|line| line.ends_with(" __init_array_start") && !line.contains(" w ")),
        "GNU ld leaves __init_array_start undefined under this script:\n{symbols}"
    );
}

/// Severity: wrong-output. Input: real-script:Linux-style `NOTES` statement
/// (`.notes : { __start_notes = .; KEEP(*(.note.*)) __stop_notes = .; }`
/// without the kernel's later `/DISCARD/ : { *(.note.GNU-stack) }`),
/// compiler-generated objects.
///
/// GNU ld gives an output section the ELF type of the first input section
/// it receives (`_bfd_elf_init_private_section_data` copies `sh_type` while
/// the output still has none). Every gcc/clang object carries an empty,
/// unallocated PROGBITS `.note.GNU-stack`, which `*(.note.*)` matches, so
/// when the first object on the command line has no real note, `.notes` is
/// SHT_PROGBITS and, with no `PHDRS`, GNU ld 2.44 writes no PT_NOTE (two
/// fewer header bytes: `.notes` at 0x4000b0, `_start` at 0x4000e4). This is
/// why the kernel discards `.note.GNU-stack` before its `.notes`. bald types
/// the section SHT_NOTE and adds a PT_NOTE, so the header grows by one
/// entry and every address after `SIZEOF_HEADERS` moves by 0x38 (`.notes` at
/// 0x4000e8, `_start` at 0x40011c); readelf/`eu-readelf -n` and tools that
/// select notes by section type or PT_NOTE see notes GNU's output lacks.
/// The round-11 script fuzzer hit it in every kernel- and GNU-shaped script
/// whose `.note.*` wildcard was not preceded by a discard.
#[test]
fn gnu_note_wildcard_output_takes_first_input_type() {
    if !x86_64_tools() {
        eprintln!("skipping: x86-64 gcc/readelf/nm not available");
        return;
    }
    let t = TestDir::new();
    let main = gcc_object(
        &t,
        "main",
        "void _start(void) {\n\
             __asm__ volatile(\"syscall\" ::\"a\"(60), \"D\"(0) : \"rcx\", \"r11\", \"memory\");\n\
             for (;;) {}\n\
         }\n",
        &["-O1", "-ffreestanding", "-fno-pic"],
    );
    let note = gcc_object(
        &t,
        "note",
        "struct elf_note { int namesz, descsz, type; char name[4]; int desc; };\n\
         __attribute__((section(\".note.myproj\"), used, aligned(4)))\n\
         static const struct elf_note version_note = { 4, 4, 1, \"PRJ\", 42 };\n",
        &["-O1"],
    );
    let script = write(
        &t,
        "n.ld",
        "ENTRY(_start)\n\
         SECTIONS\n\
         {\n\
           . = 0x400000 + SIZEOF_HEADERS;\n\
           .notes : { __start_notes = .; KEEP(*(.note.*)) __stop_notes = .; }\n\
           .text : { *(.text .text.*) }\n\
           .rodata : { *(.rodata .rodata.*) }\n\
           . = ALIGN(0x1000);\n\
           .data : { *(.data .data.*) }\n\
           .bss : { *(.bss .bss.*) *(COMMON) }\n\
         }\n",
    );
    let exe = t.path("n");
    bald_gnu(&t, &[Path::new("-T"), &script, &main, &note, Path::new("-o"), &exe]);
    let sections = stdout(Command::new("readelf").arg("-SW").arg(&exe), "readelf -S");
    let segments = stdout(Command::new("readelf").arg("-lW").arg(&exe), "readelf -l");
    let notes = sections.lines().find(|line| line.contains(" .notes ")).expect(".notes kept");
    assert!(notes.contains("PROGBITS"), "GNU ld types .notes from its first input (.note.GNU-stack):\n{sections}");
    assert!(
        !segments.lines().any(|line| line.trim_start().starts_with("NOTE ")),
        "GNU ld writes no PT_NOTE for a PROGBITS .notes:\n{segments}"
    );
}
