#![cfg(target_os = "linux")]
use crate::support::assemble;
use bald_test_support_base::bald_as;
use bald_test_support_base::elf_tools::available;
use std::path::PathBuf;
use std::process::Command;

const BTI_NOTE: &str = ".section .note.gnu.property,\"a\"\n.p2align 3\n.word 4, 16, 5\n.asciz \"GNU\"\n\
                        .word 0xc0000000, 4, 1, 0\n";

/// GNU ld 2.44 and LLD 23 link this BTI program (a call from
/// code 132 MiB past `.plt` to a shared library function, so it needs a
/// range-extension veneer to the PLT entry, with `-z force-bti`); the result
/// runs and exits 42 under `qemu-aarch64 -cpu max`.
#[test]
fn aarch64_bti_veneer_to_a_far_plt_entry_links_and_runs() {
    if !available("llvm-mc") {
        eprintln!("skip: llvm-mc unavailable");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let triple = "aarch64-linux-gnu";
    let note = assemble(d, triple, "note", BTI_NOTE);
    let lib = assemble(d, triple, "lib", ".text\n.globl ext\n.type ext,%function\next:\n bti c\n mov x0, #42\n ret\n");
    let main = assemble(
        d,
        triple,
        "main",
        ".text\n.globl _start\n.type _start,%function\n_start:\n bti c\n bl farfn\n mov x8, #93\n svc #0\n\
         .section .text.pad,\"ax\",@nobits\n.space 0x8400000\n\
         .section .text.far,\"ax\",@progbits\n.type farfn,%function\nfarfn:\n b ext\n",
    );
    for flavor in ["ld", "ld.lld"] {
        let so = d.join("libext.so");
        let out = Command::new(bald_as(d, flavor))
            .env("BALD_CACHE", "0")
            .args(["-shared", "-soname", "libext.so"])
            .arg(&lib)
            .arg(&note)
            .arg("-o")
            .arg(&so)
            .output()
            .unwrap();
        assert!(out.status.success(), "{flavor} -shared: {}", String::from_utf8_lossy(&out.stderr));
        let exe = d.join("a.out");
        let out = Command::new(bald_as(d, flavor))
            .env("BALD_CACHE", "0")
            .args(["-z", "force-bti", "-dynamic-linker", "/lib/ld-linux-aarch64.so.1"])
            .arg(&main)
            .arg(&note)
            .arg(&so)
            .arg("-o")
            .arg(&exe)
            .output()
            .unwrap();
        assert!(out.status.success(), "{flavor}: link failed: {}", String::from_utf8_lossy(&out.stderr));
        let sysroot = std::env::var_os("BALD_TEST_AARCH64_SYSROOT")
            .map(PathBuf::from)
            .unwrap_or_else(|| bald_test_support_base::cross::sysroot_path("/usr/aarch64-linux-gnu"));
        if available("qemu-aarch64-static") && sysroot.join("lib/ld-linux-aarch64.so.1").exists() {
            let run = Command::new("qemu-aarch64-static")
                .args(["-cpu", "max", "-L"])
                .arg(&sysroot)
                .arg("-E")
                .arg(format!("LD_LIBRARY_PATH={}", d.display()))
                .arg(&exe)
                .output()
                .unwrap();
            assert_eq!(run.status.code(), Some(42), "{flavor}: {}", String::from_utf8_lossy(&run.stderr));
        }
        std::fs::remove_file(&exe).unwrap();
    }
}

/// LLD 23 (and GNU ld 2.44) link this static program and it runs,
/// exiting 42 under qemu-aarch64.
#[test]
fn lld_static_far_call_with_init_array_end_links_and_runs() {
    if !available("llvm-mc") {
        eprintln!("skip: llvm-mc unavailable");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let obj = assemble(
        d,
        "aarch64-linux-gnu",
        "a",
        ".text\n.globl _start\n.type _start,%function\n_start:\n bl farfn\n\
         adrp x1, __init_array_end\n add x1, x1, :lo12:__init_array_end\n\
         adrp x2, __init_array_start\n add x2, x2, :lo12:__init_array_start\n\
         sub x1, x1, x2\n add x0, x0, x1\n mov x8, #93\n svc #0\n\
         .section .init_array,\"aw\",@init_array\n.p2align 3\n.quad 0\n\
         .section .text.pad,\"ax\",@nobits\n.space 0x8400000\n\
         .section .text.far,\"ax\",@progbits\n.type farfn,%function\nfarfn:\n mov x0, #34\n ret\n",
    );
    let exe = d.join("a.out");
    let out = Command::new(bald_as(d, "ld.lld"))
        .env("BALD_CACHE", "0")
        .args(["-static", "-e", "_start"])
        .arg(&obj)
        .arg("-o")
        .arg(&exe)
        .output()
        .unwrap();
    assert!(out.status.success(), "link failed: {}", String::from_utf8_lossy(&out.stderr));
    if available("qemu-aarch64-static") {
        let run = Command::new("qemu-aarch64-static").arg(&exe).output().unwrap();
        assert_eq!(run.status.code(), Some(42), "{}", String::from_utf8_lossy(&run.stderr));
    }
    std::fs::remove_file(&exe).unwrap();
}

/// A BTI veneer to a function without a landing pad goes through a pad,
/// `bti c; b target`. One 128 MiB into its input section is out of reach of
/// a pad before the section, so its pad follows the section, as GNU ld's
/// does, and the link succeeds with each pad branching to its target.
#[test]
fn aarch64_bti_pad_for_a_target_deep_in_its_section_follows_the_section() {
    if !available("llvm-mc") || !available("llvm-objdump") {
        eprintln!("skip: llvm-mc or llvm-objdump unavailable");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let main = assemble(
        d,
        "aarch64-linux-gnu",
        "main",
        &format!(
            "{BTI_NOTE}.text\n.globl _start\n.type _start,%function\n_start:\n bti c\n bl sfar\n b sfar2\n ret\n\
             .section .text.far,\"ax\",@progbits\n.space 0x8000000\n\
             .type sfar,%function\nsfar:\n ret\n.type sfar2,%function\nsfar2:\n nop\n ret\n"
        ),
    );
    // (The personalities share the pads; one 128 MiB link is enough.)
    for flavor in ["ld"] {
        let exe = d.join("a.out");
        let out =
            Command::new(bald_as(d, flavor)).env("BALD_CACHE", "0").arg(&main).arg("-o").arg(&exe).output().unwrap();
        assert!(out.status.success(), "{flavor}: link failed: {}", String::from_utf8_lossy(&out.stderr));
        let listing = Command::new("llvm-objdump").args(["-d", "--no-show-raw-insn"]).arg(&exe).output().unwrap();
        let listing = String::from_utf8_lossy(&listing.stdout);
        // A pad for each target: `bti c`, then a `b` to it.
        let lines: Vec<&str> = listing.lines().collect();
        for target in ["sfar", "sfar2"] {
            let padded = lines.windows(2).any(|pair| {
                pair[0].ends_with("\tbti\tc") && pair[1].contains("\tb\t") && pair[1].ends_with(&format!("<{target}>"))
            });
            assert!(padded, "{flavor}: no pad branches to {target}");
        }
        std::fs::remove_file(&exe).unwrap();
    }
}
