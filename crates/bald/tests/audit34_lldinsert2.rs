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
    let mut failures = Vec::new();
    for mode in ["-no-pie", "-pie", "-static"] {
        let exe = gcc_lld(&dir, source, &[mode, "-Wl,-T,ow.ld"], &format!("ow{}", mode.trim_start_matches('-')));
        let got = stdout_of(&exe);
        if got != "abcd|CBA\n" {
            failures.push(format!("{mode}: {got:?}"));
        }
    }
    assert!(
        failures.is_empty(),
        "OVERWRITE_SECTIONS script: constructors/destructors out of priority order \
         (LLD 23.1.1 prints \"abcd|CBA\"): {failures:?}"
    );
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
