#![cfg(target_os = "linux")]
//! Round-19 sweep of the GNU script/layout repairs (INSERT bounds, Thumb
//! aliases, `-n`/`-N` and `-Tdata`/`-Tbss` bounds, RELRO starts) and of the
//! parse-time section classification, with the round-14/16/17 mutated
//! default-script fuzzers re-run against the repaired binary. Expected
//! behaviour is GNU ld's (or LLD 23's for the ld.lld personality).

use std::path::{Path, PathBuf};
use std::process::Command;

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

fn assemble(t: &TestDir, tool: &[&str], name: &str, source: &str) -> PathBuf {
    let src = t.path(&format!("{name}.s"));
    std::fs::write(&src, source).unwrap();
    let obj = t.path(&format!("{name}.o"));
    let out = Command::new(tool[0]).args(&tool[1..]).arg(&src).arg("-o").arg(&obj).output().expect("run assembler");
    assert!(out.status.success(), "{tool:?}: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

fn link(t: &TestDir, linker: &Path, args: &[&str]) -> std::process::Output {
    Command::new(linker).env("BALD_CACHE", "0").current_dir(t.path("")).args(args).output().expect("run bald")
}

fn nm_value(image: &Path, name: &str) -> u64 {
    let out = Command::new("nm").arg(image).output().expect("run nm");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .find_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (f.len() == 3 && f[2] == name).then(|| u64::from_str_radix(f[0], 16).unwrap())
        })
        .unwrap_or_else(|| panic!("{name} missing from {}", image.display()))
}

/// Severity: runtime. Input: realistic-asm (a freestanding s390x program
/// whose startup clears `[_edata, _end)`, with an initialized `hooks` table)
/// and a realistic INSERT fragment `SECTIONS { hooks : { KEEP(*(hooks)) } }
/// INSERT BEFORE .bss;` (found by the round-16 mutated-script fuzzer rerun).
///
/// GNU ld implements `INSERT BEFORE X` as "after the output section that
/// precedes X": the fragment goes after `.data1` and the plain assignments
/// that follow it, up to the first assignment to `.`. s390x's built-in
/// script has `.data1 : {...} . = ALIGN(2); _edata = ALIGN(2); ... . =
/// ALIGN(ALIGNOF(NEXT_SECTION)); __bss_start = ALIGN(2); .bss`, so the
/// fragment lands before `. = ALIGN(2)` and `_edata` is the end of `hooks`
/// (s390x-linux-gnu-ld 2.42: `_edata` 0x10010f4, `hooks` 0x10010ec..f4;
/// same for `INSERT AFTER .data1`). bald models every target's bounds with
/// the x86-64/AArch64 statement shape (`_edata = .;` directly after
/// `.data1`) and sets `_edata` to the *start* of `hooks` (0x10010ec), so the
/// initialized table lies inside `[_edata, _end)`: the startup clear zeroes
/// it (GNU image exits 7, bald's exits 0). x86-64, i386, AArch64, RISC-V and
/// ppc64le agree with GNU for these anchors.
#[test]
fn s390x_insert_before_bss_keeps_inserted_data_below_edata() {
    if !(have("s390x-linux-gnu-as") && have("nm")) {
        eprintln!("skipping: needs s390x-linux-gnu-as and nm");
        return;
    }
    let t = TestDir::new();
    assemble(
        &t,
        &["s390x-linux-gnu-as"],
        "z",
        "\t.text\n\t.globl _start\n_start:\n\tlarl %r2,_edata\n\tlarl %r3,_end\n1:\tclgr %r2,%r3\n\tjhe 2f\n\
         \tmvi 0(%r2),0\n\tla %r2,1(%r2)\n\tj 1b\n2:\tlarl %r1,hook_tab\n\tllgc %r2,7(%r1)\n\tlghi %r1,1\n\tsvc 0\n\
         \t.data\n\t.quad 1\n\t.section hooks,\"aw\"\n\t.globl hook_tab\nhook_tab:\t.quad 7\n\t.globl hook_end\nhook_end:\n\
         \t.bss\n\t.zero 8\n",
    );
    std::fs::write(t.path("i.ld"), "SECTIONS { hooks : { KEEP(*(hooks)) } } INSERT BEFORE .bss;\n").unwrap();
    let ld = bald_as(&t, "s390x-linux-gnu-ld");
    let out = link(&t, &ld, &["z.o", "-T", "i.ld", "-o", "image"]);
    assert!(out.status.success(), "bald: {}", String::from_utf8_lossy(&out.stderr));
    let image = t.path("image");
    let (edata, hook_end) = (nm_value(&image, "_edata"), nm_value(&image, "hook_end"));
    assert!(
        edata >= hook_end,
        "_edata ({edata:#x}) must follow the inserted, initialized `hooks` table (ends {hook_end:#x}) as with \
         s390x-linux-gnu-ld (fragment after `.data1`, before `. = ALIGN(2); _edata = ALIGN(2);`)"
    );
}

/// Severity: crash. Input: real-script:GNU ld's built-in ARM script edited
/// to keep the unwind index inside `.rodata` (`.rodata : {
/// PROVIDE_HIDDEN(__exidx_start = .); *(.ARM.exidx*) PROVIDE_HIDDEN
/// (__exidx_end = .); *(.rodata .rodata.*) }`, as in bare-metal scripts that
/// fold read-only tables into one output section), linking any C/C++ program
/// with unwind tables (found by the round-16 fuzzer rerun, `merge .ARM.exidx
/// into .rodata`).
///
/// GNU ld (2.42) links: it sorts and merges the index entries in place and
/// the following input sections keep their contents (a static C++ program
/// throws and catches through the table). bald aborts with
/// "error[internal-invariant]: .ARM.exidx reservation has no distinct
/// coverage entries" whenever any other input section follows the
/// `.ARM.exidx` inputs in the same output section (`*(.ARM.exidx*)
/// *(.rodata*)`, `*(.ARM.exidx*) *(.comment)`); the index last in the output
/// section, or followed only by `LONG`/`. = ALIGN(..)`, links.
#[test]
fn gnu_arm_exidx_followed_by_other_inputs_in_one_output_section_links() {
    if !have("arm-linux-gnueabihf-as") {
        eprintln!("skipping: needs arm-linux-gnueabihf-as");
        return;
    }
    let t = TestDir::new();
    // What gcc -O1 -funwind-tables -mthumb emits for two small functions.
    assemble(
        &t,
        &["arm-linux-gnueabihf-as"],
        "f",
        "\t.syntax unified\n\t.thumb\n\t.text\n\t.globl g\n\t.type g,%function\n\t.thumb_func\n\
         g:\t.fnstart\n\tldr r3, =k\n\tand r0, r0, #3\n\tldr r0, [r3, r0, lsl #2]\n\tbx lr\n\t.fnend\n\t.size g, .-g\n\
         \t.globl _start\n\t.type _start,%function\n\t.thumb_func\n\
         _start:\t.fnstart\n\t.save {r3, lr}\n\tpush {r3, lr}\n1:\tmovs r0, #1\n\tbl g\n\tb 1b\n\t.fnend\n\t.size _start, .-_start\n\
         \t.globl __aeabi_unwind_cpp_pr0\n\t.type __aeabi_unwind_cpp_pr0,%function\n\t.thumb_func\n\
         __aeabi_unwind_cpp_pr0:\tbx lr\n\
         \t.globl __aeabi_unwind_cpp_pr1\n\t.type __aeabi_unwind_cpp_pr1,%function\n\t.thumb_func\n\
         __aeabi_unwind_cpp_pr1:\tbx lr\n\
         \t.section .rodata,\"a\"\n\t.align 2\n\t.globl k\nk:\t.word 1, 2, 3, 4\n",
    );
    std::fs::write(
        t.path("s.ld"),
        "ENTRY(_start)\nSECTIONS\n{\n  . = 0x8000;\n  .text : { *(.text*) }\n  .rodata :\n  {\n    \
         PROVIDE_HIDDEN (__exidx_start = .);\n    *(.ARM.exidx* .gnu.linkonce.armexidx.*)\n    \
         PROVIDE_HIDDEN (__exidx_end = .);\n    *(.rodata .rodata.* .gnu.linkonce.r.*)\n  }\n}\n",
    )
    .unwrap();
    let ld = bald_as(&t, "arm-linux-gnueabihf-ld");
    let out = link(&t, &ld, &["f.o", "-T", "s.ld", "-o", "image"]);
    assert!(
        out.status.success(),
        "GNU ld links an `.ARM.exidx` input followed by `.rodata` in one output section; bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Severity: wrong-output. Input: realistic-asm (a freestanding AArch64
/// program with initialized `.data` and no zero-initialized data, linked
/// `-n` for a compact image — the round-17 `-n` repair's own scenario — or
/// with a fixed `-Tbss=ADDR` as bare-metal Makefiles pass
/// `-Ttext/-Tdata/-Tbss`; found by the round-17 bounds fuzzer rerun and a
/// `-n`/`-N` sweep).
///
/// GNU ld's AArch64 (and ARM) script assigns `__bss_start = .;
/// __bss_start__ = .;` before the `.bss` statement and `_bss_end__ = .;
/// __bss_end__ = .;` after it; with no `.bss` input all of them are the
/// end of `.data` (aarch64-linux-gnu-ld 2.44, `-n`: 0x41ffec; `-Tbss`:
/// 0x4100b8). The round-17 repairs of the empty-`.bss` bounds under `-n`
/// and `-Tbss` cover `__bss_start`/`_edata`/`_end` (bald matches), but
/// bald writes the AArch64/ARM aliases `__bss_start__`, `__bss_end__` and
/// `_bss_end__` as absolute 0 (also with `--section-start=.bss=`, `-n -z
/// relro`, a `.tdata`-only image, and on arm-linux-gnueabihf). A startup that
/// clears `[__bss_start, __bss_end__)` computes a negative length; with a
/// `.bss` input and `-Tbss` bald's `__bss_start__` is the moved `.bss`
/// address while GNU's (and bald's own `__bss_start`) is the end of `.data`.
#[test]
fn aarch64_empty_bss_keeps_the_arm_bss_aliases_at_the_data_end() {
    if !(have("aarch64-linux-gnu-as") && have("nm")) {
        eprintln!("skipping: needs aarch64-linux-gnu-as and nm");
        return;
    }
    let t = TestDir::new();
    assemble(
        &t,
        &["aarch64-linux-gnu-as"],
        "n",
        "\t.text\n\t.globl _start\n_start:\tb _start\n\t.data\n\t.globl dv\ndv:\t.word 7\n",
    );
    let ld = bald_as(&t, "aarch64-linux-gnu-ld");
    for flag in ["-n", "-Tbss=0x600000"] {
        let out = link(&t, &ld, &["n.o", flag, "-o", "image"]);
        assert!(out.status.success(), "bald {flag}: {}", String::from_utf8_lossy(&out.stderr));
        let image = t.path("image");
        let bss_start = nm_value(&image, "__bss_start");
        for alias in ["__bss_start__", "__bss_end__", "_bss_end__"] {
            let value = nm_value(&image, alias);
            assert_eq!(
                value, bss_start,
                "with {flag}, {alias} must equal __bss_start ({bss_start:#x}, the end of .data) as with \
                 aarch64-linux-gnu-ld 2.44; bald gives {value:#x}"
            );
        }
    }
}
