#![cfg(target_os = "linux")]
//! Round-34 audit (round 14, strict criteria) of full linker scripts (`-T`
//! replacing the layout) in the ld.lld personality (LLDSCRIPTRUN): random
//! firmware-style scripts (MEMORY regions with `> RAM AT> ROM`,
//! `REGION_ALIAS`, PHDRS with FLAGS and FILEHDR/PHDRS, `NOLOAD`, `OVERLAY`,
//! `SORT_BY_ALIGNMENT`/`SORT_BY_NAME`/`SORT_BY_INIT_PRIORITY`, `.tdata`/
//! `.tbss` placement with `:tls`, `ALIGN(CONSTANT(MAXPAGESIZE))`, `ASSERT`,
//! `PROVIDE_HIDDEN`, `/DISCARD/`, data commands reading `ADDR`/`SIZEOF`)
//! and Linux-style user-space scripts, with `-z separate-code` /
//! `noseparate-code` / `separate-loadable-segments`, `--gc-sections`,
//! `--icf=all`, `--no-rosegment`, `--image-base`, on x86-64, AArch64,
//! RISC-V 64, ARM/Thumb and ppc64le. The freestanding images run as static
//! Linux executables (under qemu-user) whose startup loads every PT_LOAD at
//! its physical address, copies `.data`/`.tdata` from their LMAs, zeroes
//! `.bss`, sets up TLS from PT_TLS and walks `.init_array`; every observed
//! value is printed and compared with the same program linked by LLD 23.1.1.
//! Every test below runs the program it links.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::Command;

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit34-lldscriptrun-{name}-{}", std::process::id()));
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

/// Assemble `source` for `triple` with LLVM MC into `dir/name.o`.
fn asm(dir: &Path, triple: &str, name: &str, source: &str) -> PathBuf {
    let src = dir.join(format!("{name}.s"));
    std::fs::write(&src, source).unwrap();
    let obj = dir.join(format!("{name}.o"));
    let out = Command::new("llvm-mc")
        .args(["-filetype=obj", "-triple", triple])
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .output()
        .unwrap();
    assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

/// Links `objs` with bald as `ld.lld -T script`.
fn link(dir: &Path, script: &str, objs: &[PathBuf], args: &[&str], out: &str) -> Result<PathBuf, String> {
    let script_path = dir.join(format!("{out}.ld"));
    std::fs::write(&script_path, script).unwrap();
    let exe = dir.join(out);
    let result = Command::new(bald_lld(dir))
        .current_dir(dir)
        .env("BALD_CACHE", "0")
        .arg("-T")
        .arg(&script_path)
        .args(objs)
        .args(args)
        .arg("-o")
        .arg(&exe)
        .output()
        .unwrap();
    if result.status.success() { Ok(exe) } else { Err(String::from_utf8_lossy(&result.stderr).into_owned()) }
}

/// Runs `exe` (through `qemu` when given) and returns its exit status.
fn run(exe: &Path, qemu: Option<&str>) -> (Option<i32>, String) {
    let result = match qemu {
        Some(q) => Command::new(q).arg(exe).output().unwrap(),
        None => Command::new(exe).output().unwrap(),
    };
    (result.status.code(), String::from_utf8_lossy(&result.stdout).into_owned())
}

/// Severity: wrong-output (category A: the kernel refuses to load the
/// program; it dies with SIGSEGV before its first instruction).
/// Reference: LLD 23 sizes a PT_LOAD from its first to its last member
/// (`p_memsz = last->addr + last->size - first->addr`, `.tbss` included
/// when it is last), so p_memsz never falls below p_filesz. With the script
/// below (an aligned `.tdata` that holds only a symbol, all TLS variables
/// zero-initialized, both assigned `:data :tls`) LLD writes the RW LOAD as
/// filesz 0x40 / memsz 0x48 and the program exits 0.
/// Repro: `ld.lld -T s.ld a.o` with `PHDRS { text PT_LOAD FLAGS(5); data
/// PT_LOAD FLAGS(6); tls PT_TLS; }` and `.data : { *(.data) } :data
/// .tdata ALIGN(64) : { __tdata_start = .; *(.tdata) } :data :tls .tbss :
/// { *(.tbss) } :data :tls`: bald writes the RW PT_LOAD with p_filesz 0x40
/// but p_memsz 0x8 (readelf: "the segment's file size is larger than its
/// memory size"); Linux rejects the image and kills the process with
/// SIGSEGV. Without the symbol in `.tdata`, without the `ALIGN`, or without
/// `:tls` the program runs. Found by the firmware-script harness on every
/// target (an image with only zero-initialized `__thread` variables).
/// Offender: ld.lld-mode declared PT_LOAD extents
/// (`crates/bald-layout-script-phdr/src/lib.rs`, LLD branch: p_filesz runs
/// to the last member's offset, which `crates/bald-layout-script-segments/src/lld.rs`
/// `offsets` puts past the empty aligned `.tdata`, while p_memsz skips the
/// `.tbss` member and the empty `.tdata`, which is not a member).
#[test]
fn a34_lldscriptrun_01_phdrs_empty_aligned_tdata_before_tbss_keeps_memsz_over_filesz() {
    if !have("llvm-mc") {
        return;
    }
    let dir = scratch("01");
    let obj = asm(
        &dir,
        "x86_64-linux-gnu",
        "a",
        ".globl _start\n.text\n_start:\n  mov $60, %eax\n  xor %edi, %edi\n  syscall\n\
         .data\n.quad 1\n.section .tbss,\"awT\",@nobits\n.quad 0\n",
    );
    let script = "PHDRS { text PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); tls PT_TLS; }\n\
        SECTIONS {\n  . = 0x10000000;\n  .text : { *(.text) } :text\n  . = 0x20000000;\n\
        \x20 .data : { *(.data) } :data\n\
        \x20 .tdata ALIGN(64) : { __tdata_start = .; *(.tdata) } :data :tls\n\
        \x20 .tbss : { *(.tbss) } :data :tls\n}\n";
    let exe = link(&dir, script, &[obj], &[], "empty_tdata").unwrap();
    assert_eq!(run(&exe, None), (Some(0), String::new()));
}

/// Severity: wrong-output (category A: the program reads the wrong bytes;
/// in a C++ shared library a caught exception's `what()` is empty).
/// Reference: LLD 23 drops an output section whose body is only an unused
/// `PROVIDE` (and an `ALIGN`): it creates no section and does not break the
/// read-only PT_LOAD, so `.rodata` and `.rodata2` share one LOAD, file
/// offsets follow addresses, and the program below writes `ok\n` and exits
/// 7.
/// Repro: `ld.lld -T s.ld a.o` with `.rodata : { *(.rodata) } .kset :
/// ALIGN(8) { PROVIDE(__start_k = .); } .rodata2 : { *(.rodata2) }` (after
/// `. = ALIGN(CONSTANT(MAXPAGESIZE)) + (. & (CONSTANT(MAXPAGESIZE) - 1));`):
/// bald splits the R segment in two, `.rodata` at 0x4011b6 / offset 0x1b6
/// and `.rodata2` at 0x4011b9 / offset 0x11b9: both map virtual page
/// 0x401000, from file pages 0 and 0x1000, so the second mapping replaces
/// the first and the program writes three NUL bytes instead of `ok\n`. Also
/// with `-pie`, `-shared` and `-z separate-code`. Found with a GNU-style
/// user-space script for a C++ shared library (`.kset : ALIGN(8) {
/// PROVIDE(__start_kset0 = .); KEEP(*(kset0)) ... }` with no `kset0`
/// input before `.eh_frame_hdr`): the exception string in `.rodata` was
/// replaced, `e.what()` printed nothing. Without the `ALIGN`, or with a
/// plain assignment instead of the `PROVIDE`, bald matches LLD.
/// Offender: ld.lld-mode segment grouping of a removed PROVIDE-only output
/// description (`crates/bald-layout-script-segments/src/lld.rs`
/// `header_loads_prepared` / `absent` and the LOAD split in
/// `crates/bald-layout-script-segments/src/lib.rs` `layout_retained`).
#[test]
fn a34_lldscriptrun_02_provide_only_aligned_section_does_not_split_rodata_page() {
    if !have("llvm-mc") {
        return;
    }
    let dir = scratch("02");
    let obj = asm(
        &dir,
        "x86_64-linux-gnu",
        "a",
        ".text\n.globl _start\n_start:\n  lea msg(%rip), %rsi\n  mov $1, %edi\n  mov $3, %edx\n\
         \x20 mov $1, %eax\n  syscall\n  movzbl msg2(%rip), %edi\n  mov $60, %eax\n  syscall\n\
         .section .rodata,\"a\"\nmsg: .ascii \"ok\\n\"\n.section .rodata2,\"a\"\nmsg2: .byte 7\n",
    );
    let script = "SECTIONS {\n  . = 0x400000 + SIZEOF_HEADERS;\n  .text : { *(.text) }\n\
        \x20 . = ALIGN(CONSTANT(MAXPAGESIZE)) + (. & (CONSTANT(MAXPAGESIZE) - 1));\n\
        \x20 .rodata : { *(.rodata) }\n  .kset : ALIGN(8) { PROVIDE(__start_k = .); }\n\
        \x20 .rodata2 : { *(.rodata2) }\n}\n";
    for (name, script, args) in [
        ("provide_only", script.to_owned(), &[][..]),
        ("provide_used", script.to_owned(), &["-u", "__start_k"][..]),
        ("plain_symbol", script.replace("PROVIDE(__start_k = .);", "__start_k = .;"), &[][..]),
        ("address_used", script.replace("}\n", " kaddr = ADDR(.kset);\n}\n"), &[][..]),
    ] {
        let exe = link(&dir, &script, std::slice::from_ref(&obj), args, name).unwrap();
        assert_eq!(run(&exe, None), (Some(7), "ok\n".to_owned()), "{name}");
    }
}

/// Severity: valid link refused (category D).
/// Reference: LLD 23 (and GNU ld 2.44 / 2.42) drop an ARM `.ARM.exidx.*`
/// unwind index together with the code section it describes (`sh_link`)
/// when the script discards that code: the firmware/kernel-style script
/// below (`.ARM.exidx : { *(.ARM.exidx*) }` followed by `/DISCARD/ : {
/// *(.exit.text) }`) links and the program exits 7 under qemu-arm.
/// Repro: `ld.lld -T s.ld a.o` for an ARM object with `.exit.text` (any
/// function compiled by clang/gcc gets an `.ARM.exidx.exit.text` entry,
/// `.cantunwind` included): bald fails "sh_link of section `.ARM.exidx`
/// points to discarded section `.exit.text`" (as `ld` too, naming
/// `.ARM.exidx.exit.text`). Found with kernel-style scripts on ARM and
/// Thumb-2 (`/DISCARD/ : { *(.exit.text) *(.discard) }`). The rule bald
/// implements comes from SHF_LINK_ORDER metadata such as
/// `__patchable_function_entries`, which LLD does refuse after an earlier
/// placing description; ARM unwind indexes are not refused.
/// Offender: `crates/bald-layout-input-placement/src/lib.rs` `place`
/// (`discarded_later` / GNU branch applied to `SHT_ARM_EXIDX`).
#[test]
fn a34_lldscriptrun_03_arm_exidx_of_discarded_exit_text_is_dropped() {
    if !have("llvm-mc") || !have("qemu-arm-static") {
        return;
    }
    let dir = scratch("03");
    let obj = asm(
        &dir,
        "armv7a-linux-gnueabihf",
        "a",
        ".syntax unified\n.arm\n.text\n.globl _start\n.type _start,%function\n_start:\n.fnstart\n\
         \x20 mov r0, #7\n  mov r7, #1\n  svc #0\n.cantunwind\n.fnend\n\
         .section .exit.text,\"ax\",%progbits\n.globl exit_fn\n.type exit_fn,%function\nexit_fn:\n\
         .fnstart\n  bx lr\n.cantunwind\n.fnend\n",
    );
    let script = "SECTIONS {\n  . = 0x400000 + SIZEOF_HEADERS;\n  .text : { *(.text) }\n\
        \x20 . = ALIGN(0x10000);\n  .ARM.exidx : { *(.ARM.exidx*) }\n  /DISCARD/ : { *(.exit.text) }\n}\n";
    let exe = link(&dir, script, &[obj], &[], "exidx").unwrap();
    assert_eq!(run(&exe, Some("qemu-arm-static")), (Some(7), String::new()));
}
