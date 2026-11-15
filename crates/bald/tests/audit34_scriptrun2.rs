#![cfg(target_os = "linux")]
//! Round-34 audit (round 12, strict criteria) of linker scripts the program
//! reads at run time, second pass (SCRIPTRUN2): scripted shared libraries
//! (full `-T` scripts built from the GNU 2.44 built-in script, and `INSERT`
//! fragments) loaded through `DT_NEEDED` or `dlopen`, scripted PIE / static
//! programs on x86-64, i386, ARM/Thumb, ppc64le, s390x and LoongArch, and the
//! script features round 11 saw only lightly (OVERLAY load images,
//! `REGION_ALIAS`, exact-fit `MEMORY`, `.ctors`/`.init_array` priority mixes,
//! forward `ASSERT`s, page-aligned sections, symbols between output sections,
//! `PROVIDE` against a library definition, `-z separate-code`,
//! `--gc-sections` with `-shared`). Each personality is compared with its
//! own reference (GNU ld 2.44, LLD 23.1.1) by running the program.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::Command;

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit34-scriptrun2-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A directory holding `ld` (GNU personality) and `ld.lld` symlinks to
/// bald, for `gcc -B<dir>` (and `-fuse-ld=lld`).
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

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

/// Compiles and links `source` with gcc through bald (`-B` to the bald
/// symlinks; `-fuse-ld=lld` in `args` selects the ld.lld personality).
fn gcc_link(dir: &Path, source: &str, args: &[&str], out: &str) -> Result<(), String> {
    let bin = bald_bin(dir);
    let src = dir.join(format!("{out}.c"));
    std::fs::write(&src, source).unwrap();
    let result = Command::new("gcc")
        .current_dir(dir)
        .env("BALD_CACHE", "0")
        .arg("-w")
        .arg("-O1")
        .arg(format!("-B{}", bin.display()))
        .arg(&src)
        .args(args)
        .arg("-o")
        .arg(dir.join(out))
        .output()
        .unwrap();
    if result.status.success() { Ok(()) } else { Err(String::from_utf8_lossy(&result.stderr).into_owned()) }
}

fn run(dir: &Path, exe: &str) -> (Option<i32>, String) {
    let result = Command::new(dir.join(exe)).current_dir(dir).env("LD_LIBRARY_PATH", dir).output().unwrap();
    (result.status.code(), String::from_utf8_lossy(&result.stdout).into_owned())
}

/// Severity: wrong-output (category A: the program reads the wrong memory).
/// Reference: LLD 23 lays an `INSERT`ed output section that carries
/// `SUBALIGN` like any other: its address follows `.` and its PT_LOAD
/// starts at that address, so `S_start` (the section start) reads the table:
/// the program below prints `22`.
/// Repro: `gcc -pie -fuse-ld=lld -Wl,-T,ins.ld` with
/// `SECTIONS { .tb : SUBALIGN(64) { S_start = .; KEEP(*(.tb.*)) } } INSERT AFTER .text;`
/// (also `INSERT BEFORE .rodata`, `BEFORE .init_array`, `AFTER .bss`, with
/// `SUBALIGN(8)` too, PIE and non-PIE): bald as `ld.lld` gives `.tb` a
/// PT_LOAD at vaddr 0x2000 / offset 0x2000 but section address 0x2180 (the
/// old `.` plus a page, aligned), so `S_start` points 0x180 past the loaded
/// table and the program prints `0` (other layouts fault). Without
/// `SUBALIGN`, or with `ALIGN(64)`, the section and its PT_LOAD agree.
/// Found by random scripted-DSO generation (seed 36 and others), x86-64,
/// ARM, i386.
/// Offender: ld.lld-mode INSERT replay of SUBALIGN output sections
/// (`crates/bald-layout-assign-addresses/src/insert.rs` `assign`, entered via
/// `reflow_needed`'s SUBALIGN arm; section address and segment start are
/// computed separately and not reconciled).
#[test]
fn a34_scriptrun2_01_lld_insert_subalign_section_matches_its_load_segment() {
    if !have("gcc") {
        return;
    }
    let dir = scratch("01");
    std::fs::write(
        dir.join("ins.ld"),
        "SECTIONS { .tb : SUBALIGN(64) { S_start = .; KEEP(*(.tb.*)) } } INSERT AFTER .text;\n",
    )
    .unwrap();
    let program = "#include <stdio.h>\n\
                   __attribute__((used, section(\".tb.a\"))) int t[4] = {21, 22, 23, 24};\n\
                   extern int S_start[];\n\
                   int main(void) { printf(\"%d\\n\", S_start[1]); return 0; }\n";
    gcc_link(&dir, program, &["-pie", "-fPIE", "-fuse-ld=lld", "-Wl,-T,ins.ld"], "prog").unwrap();
    assert_eq!(run(&dir, "prog"), (Some(0), "22\n".to_owned()));
}

/// GNU ld's built-in script for `args` (as printed by `ld --verbose`), with
/// the `NEXT_SECTION` alignment LLD cannot parse replaced, and `insert`
/// placed before the first line that starts with `before`.
fn builtin_script_with(args: &[&str], before: &str, insert: &str) -> Option<String> {
    let out = Command::new("ld").args(args).arg("--verbose").output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let mut lines = text.lines().skip_while(|l| !l.starts_with("=====")).skip(1);
    let mut script = String::new();
    let mut placed = false;
    for line in lines.by_ref() {
        if line.starts_with("=====") {
            break;
        }
        if !placed && line.trim_start().starts_with(before) {
            script.push_str(insert);
            script.push('\n');
            placed = true;
        }
        script.push_str(&line.replace(". = ALIGN(ALIGNOF(NEXT_SECTION));", ". = ALIGN(8);"));
        script.push('\n');
    }
    placed.then_some(script)
}

/// Severity: crash (category A: the program faults before `main`).
/// Reference: LLD 23 with `-z separate-code` and a full script whose
/// read-only `.tb` sits between `.text` and `.fini` (the GNU built-in PIE
/// script with one extra statement) emits three PT_LOADs (R E / R / R E)
/// that share one virtual page *and* the same file page (offsets equal to
/// addresses), so whichever mapping wins holds the right bytes: the program
/// prints `22`.
/// Repro: `gcc -pie -fuse-ld=lld -Wl,-T,full.ld,-z,separate-code`: bald as
/// `ld.lld` keeps the three segments on virtual page 0x1000 (0x1000 R E,
/// 0x1190 R, 0x11a0 R E) but moves the file offsets of the last two a page
/// on (0x2190, 0x21a0), so the loader maps file page 0x2000 over the code at
/// 0x1000: SIGSEGV. Without `-z separate-code`, and in GNU mode (GNU ld 2.44
/// links and runs it), the program prints `22`. Also seen in scripted
/// shared libraries (`dlopen` segfaults).
/// Offender: ld.lld-mode `-z separate-code` file-offset padding for
/// script-placed segments (`crates/bald-layout-script-segments`): pads the
/// file offset of a segment that does not start a new virtual page.
#[test]
fn a34_scriptrun2_02_lld_separate_code_segments_sharing_a_page_share_its_file_page() {
    if !have("gcc") || !have("ld") {
        return;
    }
    let dir = scratch("02");
    let Some(script) = builtin_script_with(&["-pie"], ".fini ", "  .tb : { S_start = .; KEEP(*(.tb.*)) }") else {
        return;
    };
    std::fs::write(dir.join("full.ld"), script).unwrap();
    let program = "#include <stdio.h>\n\
                   __attribute__((used, section(\".tb.a\"))) const int t[4] = {21, 22, 23, 24};\n\
                   extern const int S_start[];\n\
                   int main(void) { printf(\"%d\\n\", S_start[1]); return 0; }\n";
    gcc_link(&dir, program, &["-pie", "-fPIE", "-fuse-ld=lld", "-Wl,-T,full.ld,-z,separate-code"], "prog").unwrap();
    assert_eq!(run(&dir, "prog"), (Some(0), "22\n".to_owned()));
}

/// Severity: wrong-output (category A: constructors run in the wrong order).
/// Reference: LLD 23 copies `.ctors` input sections that a script collects
/// into `.init_array` unchanged (it reverses nothing), so entries run in
/// address order. GCC emits the three pointers below as `c, b, a`, and with
/// `SECTIONS { .init_array : { KEEP(*(SORT_BY_INIT_PRIORITY(.init_array.*)))
/// KEEP(*(.init_array .ctors)) } } INSERT BEFORE .fini_array;` the LLD 23
/// program prints `cba` (also with the full GNU built-in script).
/// Repro: bald as `ld.lld` reverses each `.ctors` contribution the way GNU
/// ld does (GNU ld 2.44 prints `abc`, which bald's GNU mode matches), so the
/// constructors run `abc`. Seen in executables and scripted shared libraries
/// on x86-64, i386 and LoongArch (random seed 112: `bedca` vs LLD's `beacd`).
/// Offender: `crates/bald-layout-placement/src/legacy.rs`
/// `Array::for_section` (applies GNU's `.ctors`/`.dtors` reversal in every
/// personality).
#[test]
fn a34_scriptrun2_03_lld_ctors_in_init_array_keep_their_order() {
    if !have("gcc") {
        return;
    }
    let dir = scratch("03");
    std::fs::write(
        dir.join("ia.ld"),
        "SECTIONS { .init_array : { KEEP (*(SORT_BY_INIT_PRIORITY(.init_array.*))) KEEP (*(.init_array .ctors)) } } INSERT BEFORE .fini_array;\n",
    )
    .unwrap();
    let program = "#include <stdio.h>\n#include <stdint.h>\n\
                   static char ord[16]; static int n;\n\
                   static void a(void) { ord[n++] = 'a'; }\n\
                   static void b(void) { ord[n++] = 'b'; }\n\
                   static void c(void) { ord[n++] = 'c'; }\n\
                   __attribute__((used, section(\".ctors\"))) static void (*pa)(void) = a;\n\
                   __attribute__((used, section(\".ctors\"))) static void (*pb)(void) = b;\n\
                   __attribute__((used, section(\".ctors\"))) static void (*pc)(void) = c;\n\
                   int main(void) {\n\
                     /* the order the pointers were emitted in, lowest address first */\n\
                     uintptr_t x = (uintptr_t)&pa, y = (uintptr_t)&pb, z = (uintptr_t)&pc; char e[4] = {0};\n\
                     for (int i = 0; i < 3; i++) { uintptr_t m = x < y ? (x < z ? x : z) : (y < z ? y : z);\n\
                       e[i] = m == x ? 'a' : m == y ? 'b' : 'c'; if (m == x) x = -1; else if (m == y) y = -1; else z = -1; }\n\
                     printf(\"%s %s\\n\", ord, e); return 0; }\n";
    gcc_link(&dir, program, &["-fuse-ld=lld", "-Wl,-T,ia.ld"], "prog").unwrap();
    let (code, out) = run(&dir, "prog");
    assert_eq!(code, Some(0));
    let mut words = out.split_whitespace();
    let (ran, emitted) = (words.next().unwrap_or(""), words.next().unwrap_or("?"));
    assert_eq!(ran, emitted, "LLD 23 runs the `.ctors` entries in address order");
}

/// `(start, end)` of PT_GNU_RELRO and the address of section `name`, from
/// `readelf -lSW` (any target).
fn relro_and_section(exe: &Path, name: &str) -> (Option<(u64, u64)>, Option<u64>) {
    let out = Command::new("readelf").arg("-lSW").arg(exe).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let hex = |s: &str| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok();
    let mut relro = None;
    let mut addr = None;
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.first() == Some(&"GNU_RELRO")
            && fields.len() > 5
            && let (Some(start), Some(size)) = (hex(fields[2]), hex(fields[5]))
        {
            relro = Some((start, start + size));
        }
        if let Some(pos) = fields.iter().position(|f| *f == name)
            && fields.get(pos + 1) == Some(&"PROGBITS")
        {
            addr = fields.get(pos + 2).and_then(|f| hex(f));
        }
    }
    (relro, addr)
}

/// Severity: crash (category A: a store into a writable section faults).
/// Reference: GNU ld 2.44 for ppc64le with `-z now` and
/// `SECTIONS { .tb : { KEEP(*(.tb.*)) } } INSERT BEFORE .data;` places `.tb`
/// after the RELRO end (its `-z now` built-in script ends RELRO after `.got`,
/// which also holds `.toc`): a glibc 2.39 PIE / non-PIE / static program that
/// stores into the table prints `122`.
/// Repro: bald as `ld` keeps `.toc` and `.plt` as their own sections ahead
/// of the inserted `.tb` and extends PT_GNU_RELRO over all three (here
/// 0x1001ffe8..0x10020000 with `.tb` at 0x1001fff8), so once the loader (or
/// static glibc's start-up) makes RELRO read-only the store faults: the
/// glibc programs die with SIGSEGV under qemu-ppc64le (`-z lazy`, and the
/// same objects on x86-64 / AArch64 / RISC-V, agree with GNU). The test
/// links an assembler-only static program and checks the loader-visible
/// consequence: `.tb` must lie outside PT_GNU_RELRO.
/// Offender: GNU-mode ppc64 `-z now` RELRO end with INSERT
/// (`crates/bald-layout-assign-addresses/src/insert.rs` RELRO region /
/// `crates/bald-layout-builtin-segments` `has_insert_relro`).
#[test]
fn a34_scriptrun2_04_gnu_ppc64le_now_insert_before_data_stays_writable() {
    if !have("llvm-mc") || !have("readelf") {
        return;
    }
    let dir = scratch("04");
    let src = dir.join("a.s");
    std::fs::write(
        &src,
        "\t.abiversion 2\n\t.text\n\t.globl _start\n_start:\n\tlis 2, .TOC.@ha\n\taddi 2, 2, .TOC.@l\n\
         \taddis 3, 2, .Lc@toc@ha\n\tld 3, .Lc@toc@l(3)\n\tli 4, 7\n\tstw 4, 0(3)\n\tli 3, 42\n\tli 0, 1\n\tsc\n\
         \t.section .toc,\"aw\"\n.Lc:\t.quad tb\n\t.section .tb.a,\"aw\"\ntb:\t.long 1\n\t.data\n\t.long 5\n",
    )
    .unwrap();
    let obj = dir.join("a.o");
    let asm = Command::new("llvm-mc")
        .args(["--triple=powerpc64le-linux-gnu", "--filetype=obj"])
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .output()
        .unwrap();
    assert!(asm.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&asm.stderr));
    std::fs::write(dir.join("i.ld"), "SECTIONS { .tb : { KEEP(*(.tb.*)) } } INSERT BEFORE .data;\n").unwrap();
    let bin = bald_bin(&dir);
    let exe = dir.join("a.out");
    let link = Command::new(bin.join("ld"))
        .current_dir(&dir)
        .env("BALD_CACHE", "0")
        .args(["-static", "-z", "now", "-z", "relro", "-T", "i.ld"])
        .arg(&obj)
        .arg("-o")
        .arg(&exe)
        .output()
        .unwrap();
    assert!(link.status.success(), "ld: {}", String::from_utf8_lossy(&link.stderr));
    let (relro, tb) = relro_and_section(&exe, ".tb");
    let tb = tb.expect(".tb is emitted");
    if let Some((start, end)) = relro {
        assert!(
            !(start <= tb && tb < end),
            "writable .tb at {tb:#x} lies inside PT_GNU_RELRO {start:#x}..{end:#x}: stores into it fault once RELRO is applied"
        );
    }
}
