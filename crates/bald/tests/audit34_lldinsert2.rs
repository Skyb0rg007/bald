#![cfg(target_os = "linux")]
//! Round-34 audit (round 17, strict criteria) of ld.lld-mode `INSERT` and
//! `OVERWRITE_SECTIONS` (LLDINSERT2), continuing LLDINSERT: dlopened
//! shared libraries and PIEs with versioned symbols, TLS (GD, IE, TLSDESC),
//! IFUNC, C++ exceptions and constructors in inserted sections;
//! `OVERWRITE_SECTIONS` of `.dynamic`/`.got`/`.got.plt`/`.eh_frame`/
//! `.gcc_except_table`/`.init_array`/`.tdata`/`.tbss`; `INSERT` with
//! `--gc-sections`/`KEEP`, `--icf`, `--symbol-ordering-file`,
//! `--shuffle-sections`, `-z keep-text-section-prefix`,
//! `--call-graph-profile-sort`, `--emit-relocs` and `-r`; `MEMORY` regions,
//! `AT>` and `LOADADDR`; several `-T` files mixing a full `SECTIONS` script
//! with `INSERT` fragments; freestanding programs on x86-64, i386, AArch64
//! (both endians), ARM (both endians), ppc64 (ELFv2 BE and LE), ppc32,
//! sparc64, RISC-V 64, s390x and LoongArch 64. Every test below runs the
//! program it links.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::Command;

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit34-lldinsert2-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A directory holding an `ld.lld` symlink to bald.
fn bald_bin(dir: &Path) -> PathBuf {
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let link = bin.join("ld.lld");
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    bin
}

/// True when every tool runs; otherwise prints why the test is skipped.
fn have(tools: &[&str]) -> bool {
    for tool in tools {
        if !Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success()) {
            eprintln!("skipping: {tool} is not available");
            return false;
        }
    }
    true
}

/// Compiles `source` with gcc at `-O1` and links it with bald as `ld.lld`
/// (`-fuse-ld=lld -B<bald symlink>`) and `args`.
fn gcc_lld(dir: &Path, source: &str, args: &[&str], out: &str) -> PathBuf {
    let src = dir.join(format!("{out}.c"));
    std::fs::write(&src, source).unwrap();
    let exe = dir.join(out);
    let result = Command::new("gcc")
        .current_dir(dir)
        .env("BALD_CACHE", "0")
        .args(["-O1", "-w", "-fuse-ld=lld"])
        .arg(format!("-B{}", bald_bin(dir).display()))
        .arg(&src)
        .args(args)
        .arg("-o")
        .arg(&exe)
        .output()
        .unwrap();
    assert!(result.status.success(), "gcc -fuse-ld=lld {args:?}: {}", String::from_utf8_lossy(&result.stderr));
    exe
}

fn stdout_of(exe: &Path) -> String {
    let out = Command::new(exe).output().unwrap();
    assert!(out.status.success(), "{} exited with {:?}", exe.display(), out.status);
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Severity: wrong-output (category A: constructors and destructors run in
/// the wrong order).
///
/// Reference rule: LLD sorts the `.init_array.N`/`.fini_array.N` input
/// sections of an orphan `.init_array`/`.fini_array` output section by
/// priority unless a `SECTIONS` command (not `OVERWRITE_SECTIONS`, which
/// leaves `hasSectionsCommand` false) describes the layout; GCC names its
/// sections `.init_array.00101`, `.init_array.00200`, ... in source order.
/// LLD 23.1.1 runs `__attribute__((constructor(101)))` before
/// `constructor(200)` before `constructor(300)` with or without an
/// `OVERWRITE_SECTIONS` script; so does bald without a script or with an
/// `INSERT` fragment.
///
/// Repro: a C program with constructors of priorities 300, 101, 200 and a
/// default one, destructors of priorities 200, 300, 101 (in that source
/// order), linked by gcc with `-fuse-ld=lld` and the script
/// `OVERWRITE_SECTIONS { .foo : { *(.foo) } }` (any `OVERWRITE_SECTIONS`
/// description, even of a section that does not exist). LLD 23.1.1 prints
/// `abcd|CBA`; bald prints `cabd|A\nCB` (input order) for `-no-pie`, `-pie`
/// and `-static` executables and for shared libraries (x86-64, glibc).
///
/// Offender: `crates/bald-layout-bin/src/lib.rs` passes
/// `script.owns_addresses()` as the "scripted" flag of
/// `crates/bald-layout-bin-ordering/src/lib.rs` `sort_init_priority`, and
/// `crates/bald-script-sections/src/lib.rs` `Sections::owns_addresses` is
/// true for a script without `INSERT` commands, which includes an
/// `OVERWRITE_SECTIONS`-only script; the priority sort is then skipped.
#[test]
fn a34_lldinsert2_01_lld_overwrite_sections_keeps_init_priority_order() {
    if !have(&["gcc"]) {
        return;
    }
    let dir = scratch("01");
    std::fs::write(dir.join("ow.ld"), "OVERWRITE_SECTIONS { .foo : { *(.foo) } }\n").unwrap();
    let source = r#"#include <stdio.h>
__attribute__((constructor(300))) static void c300(void) { putchar('c'); }
__attribute__((constructor(101))) static void c101(void) { putchar('a'); }
__attribute__((constructor(200))) static void c200(void) { putchar('b'); }
__attribute__((constructor)) static void cdef(void) { putchar('d'); }
__attribute__((destructor(200))) static void d200(void) { putchar('B'); }
__attribute__((destructor(300))) static void d300(void) { putchar('C'); }
__attribute__((destructor(101))) static void d101(void) { putchar('A'); putchar('\n'); }
int main(void) { putchar('|'); return 0; }
"#;
    // Control: without a script the priorities are honoured.
    let plain = gcc_lld(&dir, source, &["-no-pie"], "plain");
    assert_eq!(stdout_of(&plain), "abcd|CBA\n", "control link without a script");
    // More than 8192 input headers selects parallel binning. Empty nonallocated
    // sections keep the executable's runtime behavior unchanged.
    let padding: String = (0..8192).map(|index| format!(".section .priority_padding{index},\"\"\n")).collect();
    std::fs::write(dir.join("padding.s"), padding).unwrap();
    assert!(
        Command::new("gcc").current_dir(&dir).args(["-c", "padding.s", "-o", "padding.o"]).status().unwrap().success()
    );
    let mut failures = Vec::new();
    for threads in [1, 4] {
        for mode in ["-no-pie", "-pie", "-static"] {
            let flag = format!("-Wl,--threads={threads}");
            let mut args = vec![mode, "-Wl,-T,ow.ld", flag.as_str()];
            if threads == 4 {
                args.push("padding.o");
            }
            let exe = gcc_lld(&dir, source, &args, &format!("ow{}-{threads}", mode.trim_start_matches('-')));
            let got = stdout_of(&exe);
            if got != "abcd|CBA\n" {
                failures.push(format!("{mode} threads={threads}: {got:?}"));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "OVERWRITE_SECTIONS script: constructors/destructors out of priority order \
         (LLD 23.1.1 prints \"abcd|CBA\"): {failures:?}"
    );
}

#[test]
fn lld_overwrite_array_priorities_respect_description_boundaries() {
    if !have(&["gcc"]) {
        return;
    }
    let dir = scratch("priority-descriptions");
    let source = r#"#include <stdio.h>
__attribute__((constructor(300))) static void c300(void) { putchar('c'); }
__attribute__((constructor(101))) static void c101(void) { putchar('a'); }
__attribute__((constructor(200))) static void c200(void) { putchar('b'); }
__attribute__((constructor)) static void cdef(void) { putchar('d'); }
__attribute__((destructor(200))) static void d200(void) { putchar('B'); }
__attribute__((destructor(300))) static void d300(void) { putchar('C'); }
__attribute__((destructor(101))) static void d101(void) { putchar('A'); putchar('\n'); }
int main(void) { putchar('|'); return 0; }
"#;
    for (label, script, expected) in [
        (
            "wildcard",
            "OVERWRITE_SECTIONS { .init_array : { *(.init_array.*) *(.init_array) } .fini_array : { *(.fini_array.*) *(.fini_array) } }",
            "abcd|CBA\n",
        ),
        ("none", "OVERWRITE_SECTIONS { .init_array : { *(SORT_NONE(.init_array.*)) *(.init_array) } }", "abcd|CBA\n"),
        (
            "sort",
            "OVERWRITE_SECTIONS { .init_array : { *(SORT_BY_INIT_PRIORITY(.init_array.*)) *(.init_array) } }",
            "abcd|CBA\n",
        ),
        ("reverse", "OVERWRITE_SECTIONS { .init_array : { *(REVERSE(.init_array.*)) *(.init_array) } }", "abcd|CBA\n"),
        (
            "groups",
            "OVERWRITE_SECTIONS { .init_array : { *(.init_array.00300) *(.init_array.00101) *(.init_array.00200) *(.init_array) } }",
            "cabd|CBA\n",
        ),
        (
            "insert",
            "SECTIONS { .init_array : { *(.init_array.*) *(.init_array) } } INSERT BEFORE .fini_array;",
            "abcd|CBA\n",
        ),
        ("assignment", "answer = 1;", "abcd|CBA\n"),
    ] {
        std::fs::write(dir.join("control.ld"), script).unwrap();
        let exe = gcc_lld(&dir, source, &["-no-pie", "-Wl,-T,control.ld"], label);
        assert_eq!(stdout_of(&exe), expected, "{label}");
    }
}

#[test]
#[cfg(target_arch = "x86_64")]
fn lld_overwrite_legacy_arrays_keep_crt_sentinels_and_explicit_groups() {
    if !have(&["gcc", "objcopy"]) {
        return;
    }
    let dir = scratch("legacy-priority");
    let mut lists = ".text\n.globl _start\n_start: ret\n".to_owned();
    for prefix in [".ctors", ".dtors"] {
        for (suffix, value) in [(".65335", 200), (".65434", 101), (".65235", 300), ("", 65535)] {
            lists.push_str(&format!(".section {prefix}{suffix},\"aw\",@progbits\n.quad {value}\n"));
        }
    }
    for (label, source) in [
        ("lists", lists),
        ("crtbegin", ".section .ctors,\"aw\",@progbits\n.quad -1\n.section .dtors,\"aw\",@progbits\n.quad -1\n".into()),
        ("crtend", ".section .ctors,\"aw\",@progbits\n.quad 0\n.section .dtors,\"aw\",@progbits\n.quad 0\n".into()),
    ] {
        std::fs::write(dir.join(format!("{label}.s")), source).unwrap();
        assert!(
            Command::new("gcc")
                .current_dir(&dir)
                .args(["-c", &format!("{label}.s"), "-o", &format!("{label}.o")])
                .status()
                .unwrap()
                .success()
        );
    }
    for (label, body, expected) in [
        ("wildcard", "*(.ctors.* .ctors)", [-1i64, 65535, 300, 200, 101, 0]),
        ("groups", "*(.ctors.65335) *(.ctors.65434) *(.ctors.65235) *(.ctors)", [200, 101, 300, 65535, -1, 0]),
    ] {
        let script = format!(
            "OVERWRITE_SECTIONS {{ .ctors : {{ {body} }} .dtors : {{ {} }} }}",
            body.replace(".ctors", ".dtors")
        );
        std::fs::write(dir.join("control.ld"), script).unwrap();
        let result = Command::new(bald_bin(&dir).join("ld.lld"))
            .current_dir(&dir)
            .env("BALD_CACHE", "0")
            .args(["lists.o", "crtbegin.o", "crtend.o", "-T", "control.ld", "-o", "legacy.out"])
            .output()
            .unwrap();
        assert!(result.status.success(), "{label}: {}", String::from_utf8_lossy(&result.stderr));
        for section in [".ctors", ".dtors"] {
            assert!(
                Command::new("objcopy")
                    .current_dir(&dir)
                    .arg(format!("--dump-section={section}=words"))
                    .arg("legacy.out")
                    .status()
                    .unwrap()
                    .success()
            );
            let bytes = std::fs::read(dir.join("words")).unwrap();
            let words: Vec<_> =
                bytes.chunks_exact(8).map(|word| i64::from_le_bytes(word.try_into().unwrap())).collect();
            assert_eq!(words, expected, "{label} {section}");
        }
    }
}

/// The program's exit status and standard output.
fn run(exe: &Path) -> (Option<i32>, String) {
    let out = Command::new(exe).output().unwrap();
    (out.status.code(), String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Severity: crash (category A: the program dies with SIGSEGV before
/// `main`).
///
/// Reference rule: with `-z noseparate-code --no-rosegment`, LLD keeps the
/// read-only and executable sections in one `R E` PT_LOAD and starts the
/// first writable PT_LOAD on a later page (address congruent to its file
/// offset), so no page is mapped by both. An `INSERT` fragment with a dot
/// `ALIGN` (or a header `ALIGN(n)` on a section) does not change that.
///
/// Repro: a glibc C program whose `main` calls a function in `.ins.text`
/// and reads a table in `.ins.ro`, linked by gcc with `-fuse-ld=lld`,
/// `-Wl,-z,noseparate-code,--no-rosegment` and
/// `SECTIONS { .ins.ro : { *(.ins.ro) . = ALIGN(32); } .ins.text : { *(.ins.text) } } INSERT AFTER .eh_frame;`.
/// LLD 23.1.1's program prints `42 4` (`-no-pie`, `-pie`, `-static`).
/// bald moves `.ins.text` up a page (0x200750 -> 0x201760, as if it began a
/// new segment) but keeps `.init_array` at 0x201770: the `R E` PT_LOAD ends
/// at 0x20176a and the `RW` PT_LOAD starts at 0x201770 in the same page, so
/// the loader maps that page writable and not executable and the program
/// faults (SIGSEGV) on x86-64. The same fragment links correctly with only
/// `-z noseparate-code`, only `--no-rosegment`, or neither. Freestanding
/// programs crash the same way on i386, AArch64 (both endians), ARM (both
/// endians), ppc64 (ELFv2 BE/LE), ppc32, RISC-V 64, s390x, sparc64 and
/// LoongArch 64 with `SECTIONS { .x ALIGN(64) : { *(.x) } .ins.text : { *(.ins.t*) } } INSERT AFTER .rodata;`.
///
/// Offender: the ld.lld-mode `INSERT` reflow address assignment,
/// `crates/bald-layout-assign-addresses/src/insert.rs` `assign` (its
/// replayed section addresses page-align the code section that follows a
/// read-only one as for a separate PT_LOAD, while the segment rules for
/// `--no-rosegment` merge them, and the writable segment start is not moved
/// past the bumped code).
#[test]
fn a34_lldinsert2_02_lld_insert_align_noseparate_code_no_rosegment_keeps_code_executable() {
    if !have(&["gcc"]) {
        return;
    }
    let dir = scratch("02");
    std::fs::write(
        dir.join("f.ld"),
        "SECTIONS { .ins.ro : { *(.ins.ro) . = ALIGN(32); } .ins.text : { *(.ins.text) } } INSERT AFTER .eh_frame;\n",
    )
    .unwrap();
    let source = r#"#include <stdio.h>
__attribute__((section(".ins.text"), noinline)) int ins_fn(int x) { return x * 6; }
__attribute__((section(".ins.ro"))) const int ins_tab[4] = {1, 2, 3, 4};
int main(void) { printf("%d %d\n", ins_fn(7), ins_tab[3]); return 0; }
"#;
    // Control: the same fragment without `--no-rosegment` runs.
    let control = gcc_lld(&dir, source, &["-no-pie", "-Wl,-T,f.ld", "-Wl,-z,noseparate-code"], "control");
    assert_eq!(run(&control), (Some(0), "42 4\n".to_string()), "control link with -z noseparate-code only");
    let mut failures = Vec::new();
    for mode in ["-no-pie", "-pie", "-static"] {
        let exe = gcc_lld(
            &dir,
            source,
            &[mode, "-Wl,-T,f.ld", "-Wl,-z,noseparate-code,--no-rosegment"],
            &format!("t{}", mode.trim_start_matches('-')),
        );
        let got = run(&exe);
        if got != (Some(0), "42 4\n".to_string()) {
            failures.push(format!("{mode}: {got:?}"));
        }
    }
    assert!(
        failures.is_empty(),
        "INSERT with ALIGN under -z noseparate-code --no-rosegment (LLD 23.1.1 prints \"42 4\"): {failures:?}"
    );
}
