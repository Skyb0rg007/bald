#![cfg(target_os = "linux")]
//! Round-20 audit of the fresh script layout repairs (ARM-family BSS
//! aliases, ordered GNU `PROVIDE`, LLD synthetic `.bss` flag inheritance).
//! Expected behaviour is GNU ld 2.44's for the GNU personality and LLD 23's
//! for the ld.lld personality.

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

fn run_ok(command: &mut Command, what: &str) {
    let out = command.output().unwrap_or_else(|e| panic!("run {what}: {e}"));
    assert!(out.status.success(), "{what}: {}", String::from_utf8_lossy(&out.stderr));
}

fn link(t: &TestDir, linker: &Path, args: &[&str]) -> Output {
    Command::new(linker).env("BALD_CACHE", "0").current_dir(t.path("")).args(args).output().expect("run bald")
}

fn link_ok(t: &TestDir, linker: &Path, args: &[&str]) {
    let out = link(t, linker, args);
    assert!(out.status.success(), "bald {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

/// `name -> value` for every symbol `nm` lists.
fn nm(image: &Path) -> Vec<(String, u64)> {
    let out = Command::new("nm").arg(image).output().expect("run nm");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            (fields.len() == 3).then(|| (fields[2].to_string(), u64::from_str_radix(fields[0], 16).unwrap()))
        })
        .collect()
}

/// Severity: wrong-output. Input: real-script:cortex-m-rt style `link.x`
/// with a `memory.x` that `PROVIDE`s `_stack_start` (INCLUDEd first) and a
/// fallback `PROVIDE(_stack_start = __board_stack_top)` naming a board
/// support library's symbol (the round-20 PROVIDE repair's scenario, with
/// the fallback's operand in an archive instead of another `PROVIDE`).
///
/// GNU ld takes the first `PROVIDE` of a referenced name; the later one is
/// never evaluated and its operand creates no demand, so the archive member
/// defining `__board_stack_top` is not loaded (GNU ld 2.44: no
/// `__board_stack_top`, `board_hooks` or `.init_array` in the output). The
/// round-20 repair stopped the skipped `PROVIDE`'s operand from being
/// resolved, but bald's archive-extraction demand (`bald-elf-expression-
/// demand`) still records every `PROVIDE`'s reads: it extracts
/// `libbsp.a(board.o)`, so the board's data and its constructor
/// (`board_init` in `.init_array`) are linked into the firmware, which
/// GNU ld leaves out. The same happens after a plain `_stack_start = ...;`
/// or a `PROVIDE_HIDDEN` of the name; LLD 23 (and bald's ld.lld mode)
/// extracts the member, as LLD evaluates every `PROVIDE`.
#[test]
fn gnu_skipped_provide_operand_does_not_extract_an_archive_member() {
    if !have("as") || !have("ar") || !have("nm") {
        eprintln!("skipping: as, ar or nm is missing");
        return;
    }
    let t = TestDir::new();
    write(&t, "rt.s", ".globl _start\n.text\n_start: ret\n.data\n.quad _stack_start\n");
    write(
        &t,
        "board.s",
        ".section .data.board,\"aw\"\n.globl __board_stack_top\n.set __board_stack_top, 0x20004000\n\
         .globl board_hooks\nboard_hooks: .quad 0x1234\n\
         .section .init_array,\"aw\"\n.quad board_init\n.text\nboard_init: ret\n",
    );
    for name in ["rt", "board"] {
        run_ok(
            Command::new("as").current_dir(t.path("")).args([&format!("{name}.s"), "-o", &format!("{name}.o")]),
            "as",
        );
    }
    run_ok(Command::new("ar").current_dir(t.path("")).args(["rcs", "libbsp.a", "board.o"]), "ar");
    write(
        &t,
        "memory.x",
        "MEMORY\n{\n  FLASH : ORIGIN = 0x08000000, LENGTH = 256K\n  RAM : ORIGIN = 0x20000000, LENGTH = 64K\n\
         \x20 CCRAM : ORIGIN = 0x10000000, LENGTH = 8K\n}\n\
         PROVIDE(_stack_start = ORIGIN(CCRAM) + LENGTH(CCRAM));\n",
    );
    write(
        &t,
        "link.x",
        "INCLUDE memory.x\nSECTIONS\n{\n  PROVIDE(_stack_start = __board_stack_top);\n\
         \x20 .text : { *(.text*) } > FLASH\n  .init_array : { KEEP(*(.init_array)) } > FLASH\n\
         \x20 .data : { *(.data*) } > RAM AT > FLASH\n}\n",
    );
    let ld = bald_as(&t, "ld");
    link_ok(&t, &ld, &["rt.o", "-T", "link.x", "-L.", "-lbsp", "-o", "rt.elf"]);
    let symbols = nm(&t.path("rt.elf"));
    let stack = symbols.iter().find(|(name, _)| name == "_stack_start").map(|s| s.1);
    assert_eq!(stack, Some(0x1000_2000), "{symbols:?}");
    let extracted: Vec<_> = symbols
        .iter()
        .filter(|(name, _)| ["__board_stack_top", "board_hooks", "board_init"].contains(&name.as_str()))
        .collect();
    assert!(
        extracted.is_empty(),
        "GNU ld never reads the skipped PROVIDE's `__board_stack_top`, so libbsp.a(board.o) stays out; \
         bald linked it: {extracted:?}"
    );
}

/// Severity: wrong-output. Input: compiler-generated (aarch64-linux-gnu-gcc
/// `-O1` unit with two initialised `int`s and no zero-initialised data)
/// plus a realistic startup that clears `[__bss_start__, __bss_end__)` (the
/// round-19 `aarch64_empty_bss_keeps_the_arm_bss_aliases_at_the_data_end`
/// scenario, with `.data` ending on a 4-byte boundary).
///
/// GNU ld's AArch64 script assigns `_bss_end__ = .; __bss_end__ = .;` after
/// the `.bss` statement, whose `. = ALIGN(. != 0 ? 64 / 8 : 1)` is inside
/// the output section: with no `.bss` input the section is dropped and the
/// aliases are the end of `.data`, equal to `_edata`/`__bss_start__`
/// (aarch64-linux-gnu-ld 2.44: all 0x41fff0 for this program). The round-20
/// repair defines the aliases again, but always rounds `__bss_end__` and
/// `_bss_end__` up to 8 bytes, even when `.bss` is absent: bald's `_edata`
/// and `__bss_start__` are 0x410164 while `__bss_end__` is 0x410168, so the
/// startup's clear loop writes 4 bytes past the end of the image's data
/// (past `p_memsz`), and a linker-map/size check of `[__bss_start__,
/// __bss_end__)` reports BSS that does not exist.
#[test]
fn aarch64_empty_bss_end_alias_is_not_rounded_past_the_data_end() {
    if !have("aarch64-linux-gnu-gcc") || !have("aarch64-linux-gnu-as") || !have("nm") {
        eprintln!("skipping: needs aarch64-linux-gnu-gcc and -as");
        return;
    }
    let t = TestDir::new();
    write(&t, "c.c", "int v0 = 1;\nint v1 = 2;\nint get(void) { return v0 + v1; }\n");
    run_ok(
        Command::new("aarch64-linux-gnu-gcc").current_dir(t.path("")).args(["-O1", "-c", "c.c", "-o", "c.o"]),
        "gcc",
    );
    write(
        &t,
        "s.s",
        ".globl _start\n_start:\n adrp x0, __bss_start__\n add x0, x0, :lo12:__bss_start__\n\
         \x20adrp x1, __bss_end__\n add x1, x1, :lo12:__bss_end__\n\
         1: cmp x0, x1\n b.hs 2f\n str wzr, [x0], #4\n b 1b\n2: bl get\n mov x8, #93\n svc #0\n",
    );
    run_ok(Command::new("aarch64-linux-gnu-as").current_dir(t.path("")).args(["s.s", "-o", "s.o"]), "as");
    let ld = bald_as(&t, "aarch64-linux-gnu-ld");
    link_ok(&t, &ld, &["s.o", "c.o", "-o", "image"]);
    let symbols = nm(&t.path("image"));
    let value = |name: &str| symbols.iter().find(|s| s.0 == name).map(|s| s.1);
    let edata = value("_edata").expect("_edata");
    assert_eq!(value("__bss_start__"), Some(edata), "{symbols:x?}");
    assert_eq!(
        (value("__bss_end__"), value("_bss_end__")),
        (Some(edata), Some(edata)),
        "GNU ld's __bss_end__/_bss_end__ follow the dropped empty .bss at the end of .data (_edata {edata:#x}); \
         bald: {symbols:x?}"
    );
}

/// The "Function objects" binding line for `symbol` in one part of an
/// `objdump --ctf` dump.
fn ctf_binding<'a>(part: &'a str, symbol: &str) -> Option<&'a str> {
    part.lines().find(|line| line.trim_start().starts_with(&format!("{symbol} -> ")))
}

/// Severity: wrong-output. Input: compiler-generated (three `gcc -gctf -O1
/// -c` files: a.c and b.c carry a stale `extern enum e f(void);` with their
/// `enum e { A = 8, B }`, c.c defines `const char *f(void)` and its own
/// `enum e { C = 8 }`; found by re-running the round-19 CTF differential
/// fuzzer, seeds 1018 and 1037, which matched GNU ld before the round-20
/// popularity repair).
///
/// libctf keeps the most popular of the conflicting function types named
/// `f` (first input on a tie) in the shared parent; here that is a.c/b.c's
/// `enum e (*) ()`, which cites the conflicting `enum e` and so must live in
/// the children, and the losing `const char *(*) ()` moves to c.c's child as
/// well: GNU ld 2.44's `-r` output has no `f` binding in the parent and one
/// in each child. The round-20 `binding_conflicts` vote
/// (crates/bald-ctf-dedup/src/bindings.rs) ranks a non-private shape above
/// any private one before counting votes, so bald keeps c.c's minority
/// `const char *(*) ()` in the parent (and drops c.c's child binding):
/// `ctf_lookup_by_symbol_name(parent, "f")` answers with a prototype GNU's
/// parent does not have.
#[test]
fn private_popular_prototype_keeps_the_minority_binding_out_of_the_parent() {
    if !have("gcc") || !have("objdump") {
        eprintln!("skipping: gcc/objdump not available");
        return;
    }
    let t = TestDir::new();
    let sources = [
        ("a", "enum e { A = 8, B };\nextern enum e f(void);\nvoid *u(void) { return (void *)&f; }\n"),
        ("b", "enum e { A = 8, B };\nextern enum e f(void);\nvoid *v(void) { return (void *)&f; }\n"),
        ("c", "enum e { C = 8 };\nenum e g;\nconst char *f(void) { return 0; }\n"),
    ];
    for (name, source) in sources {
        write(&t, &format!("{name}.c"), source);
        let out = Command::new("gcc")
            .current_dir(t.path(""))
            .args(["-gctf", "-O1", "-c", &format!("{name}.c"), "-o", &format!("{name}.o")])
            .output()
            .expect("run gcc");
        if !out.status.success() {
            eprintln!("skipping: gcc -gctf unsupported: {}", String::from_utf8_lossy(&out.stderr));
            return;
        }
    }
    let ld = bald_as(&t, "ld");
    link_ok(&t, &ld, &["-r", "a.o", "b.o", "c.o", "-o", "all.o"]);
    let dump = Command::new("objdump").current_dir(t.path("")).args(["--ctf=.ctf", "all.o"]).output().unwrap();
    let text = String::from_utf8_lossy(&dump.stdout).into_owned();
    if !text.contains("Function objects") {
        eprintln!("skipping: objdump cannot read CTF");
        return;
    }
    let parent = text.split("CTF archive member:").next().unwrap_or("");
    let child = text
        .split("CTF archive member:")
        .find(|part| part.lines().next().is_some_and(|line| line.trim_end().ends_with("/c.c:")))
        .unwrap_or("");
    assert_eq!(
        (ctf_binding(parent, "f"), ctf_binding(child, "f").is_some()),
        (None, true),
        "GNU ld 2.44 keeps no `f` binding in the parent (the popular `enum e (*) ()` is private) and \
         c.c's `const char *(*) ()` in c.c's child; bald:\n{text}"
    );
}

/// Severity: wrong-output. Input: realistic-asm (a freestanding s390x
/// program with initialised `.data`, a 5-byte `.banner` string table and no
/// zero-initialised data) and the realistic INSERT fragment `SECTIONS {
/// .banner : { KEEP(*(.banner)) } } INSERT BEFORE .bss;` (the round-19
/// `s390x_insert_before_bss_keeps_inserted_data_below_edata` shape, with an
/// odd-sized inserted table and an empty `.bss`; also `INSERT AFTER .data`).
///
/// s390x's built-in script runs `. = ALIGN(2); _edata = ALIGN(2); ... . =
/// ALIGN(ALIGNOF(NEXT_SECTION)); __bss_start = .;` after the inserted
/// fragment, so `__bss_start` never precedes `_edata` (s390x-linux-gnu-ld
/// 2.42: `banner` 0x10010cc..d1, `_edata` 0x10010d2, `__bss_start`
/// 0x10010d4). The round-20 repair moved s390x's `_edata` behind the
/// fragment (0x10010d2, as GNU), but with no `.bss` input bald still puts
/// `__bss_start` at the fragment's unaligned end, 0x10010d1, *below*
/// `_edata`: `[__bss_start, _end)` overlaps the initialised data range
/// `[.., _edata)`, and size tools or startups that take `__bss_start -
/// _edata` as padding see a negative gap. With any `.bss` input, and on the
/// other six GNU targets, bald matches GNU ld.
#[test]
fn s390x_insert_with_empty_bss_keeps_bss_start_after_edata() {
    if !have("s390x-linux-gnu-as") || !have("nm") {
        eprintln!("skipping: needs s390x-linux-gnu-as and nm");
        return;
    }
    let t = TestDir::new();
    write(
        &t,
        "v.s",
        "\t.text\n\t.globl _start\n_start:\n\tlarl %r1,banner\n\tllgc %r2,0(%r1)\n\tlghi %r1,1\n\tsvc 0\n\
         \t.data\n\t.quad 1\n\t.section .banner,\"aw\"\n\t.globl banner\nbanner:\t.asciz \"boot\"\n",
    );
    run_ok(Command::new("s390x-linux-gnu-as").current_dir(t.path("")).args(["v.s", "-o", "v.o"]), "as");
    write(&t, "v.ld", "SECTIONS { .banner : { KEEP(*(.banner)) } } INSERT BEFORE .bss;\n");
    let ld = bald_as(&t, "s390x-linux-gnu-ld");
    link_ok(&t, &ld, &["v.o", "-T", "v.ld", "-o", "image"]);
    let symbols = nm(&t.path("image"));
    let value = |name: &str| symbols.iter().find(|s| s.0 == name).map(|s| s.1).unwrap_or_else(|| panic!("{name}"));
    let (edata, bss_start) = (value("_edata"), value("__bss_start"));
    assert!(
        bss_start >= edata && bss_start % 2 == 0,
        "s390x-linux-gnu-ld aligns dot after `_edata = ALIGN(2)` before `__bss_start = .` (here _edata 0x10010d2, \
         __bss_start 0x10010d4); bald: _edata {edata:#x}, __bss_start {bss_start:#x}"
    );
}
