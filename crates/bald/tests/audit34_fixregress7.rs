#![cfg(target_os = "linux")]
//! Round-34 FIXREGRESS7 (round 10, strict criteria): run-time regressions in
//! fixes landed after FIXREGRESS6 (`8a565b92a7`..`8956e35152`), and repairs
//! whose rule does not cover a neighbouring input.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::Command;

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit34-fixregress7-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// `ld` (GNU personality) or `ld.lld` naming bald.
fn driver(dir: &Path, name: &str) -> PathBuf {
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    link
}

fn run(program: &str, args: &[&str], dir: &Path) -> std::process::Output {
    Command::new(program).current_dir(dir).env("BALD_CACHE", "0").args(args).output().unwrap()
}

fn ok(program: &str, args: &[&str], dir: &Path) -> String {
    let out = run(program, args, dir);
    assert!(
        out.status.success(),
        "{program} {args:?}: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

fn link(dir: &Path, personality: &str, args: &[&str]) {
    let ld = driver(dir, personality);
    ok(ld.to_str().unwrap(), args, dir);
}

/// `(vaddr, memsz)` of the image's `PT_GNU_RELRO`.
fn relro(dir: &Path, image: &str) -> (u64, u64) {
    let headers = ok("readelf", &["-lW", image], dir);
    let line = headers.lines().find(|line| line.trim_start().starts_with("GNU_RELRO")).expect("PT_GNU_RELRO");
    let fields: Vec<&str> = line.split_whitespace().collect();
    let hex = |field: &str| u64::from_str_radix(field.trim_start_matches("0x"), 16).unwrap();
    (hex(fields[2]), hex(fields[5]))
}

/// Severity: crash (run time, glibc 2.33 and older; category A/C).
/// Reference: GNU ld (`elf_x86_64_late_size_sections`,
/// `elf_x86_64_size_dynamic_sections`) puts the descriptors of a lazily
/// bound shared library's `R_X86_64_TLSDESC` records (`DT_JMPREL` with
/// `DT_TLSDESC_PLT`/`DT_TLSDESC_GOT`) in `.got.plt`, after the jump slots,
/// outside `PT_GNU_RELRO`: the loader's lazy TLS-descriptor resolver
/// (`_dl_tlsdesc_resolve_rela_fixup`, glibc up to 2.33, as on Debian 11,
/// Ubuntu 20.04 and RHEL 8) rewrites the descriptor on first use, after
/// RELRO has been made read-only. GNU ld 2.44 and 2.42: descriptors at
/// `.got.plt`+0x20.., RELRO ends before them.
/// Repro: `leaq x@tlsdesc(%rip), %rax; call *x@tlscall(%rax)` (and the same
/// for an undefined `ext`), `ld -shared` (lazy binding, default `-z relro`):
/// bald writes the `R_X86_64_TLSDESC` records in `.rela.plt` with
/// `DT_TLSDESC_PLT`/`DT_TLSDESC_GOT` but allocates the descriptors in `.got`
/// inside `PT_GNU_RELRO`. Under glibc <= 2.33 the first access through such
/// a descriptor jumps to the TLSDESC PLT stub, whose resolver stores the
/// resolved entry into the read-only descriptor: SIGSEGV. (glibc >= 2.34
/// resolves TLSDESC eagerly, which is why the program runs on this host.)
/// Regression from the A34-TLSLAYOUT-02 repair (`3e375755f9`, lazy GNU
/// x86-64 descriptors); before it the records were eager `.rela.dyn` ones.
/// Offending function: GOT layout for `bald-layout-dyn-options`
/// `lazy_tlsdesc` descriptors (`GotEntry::TlsDesc` slots stay in `.got`;
/// `crates/bald-output-dyn-records/src/tls.rs` `write_lazy` names them).
#[test]
fn gnu_lazy_tls_descriptors_stay_outside_relro() {
    let dir = scratch("tlsdesc-relro");
    std::fs::write(
        dir.join("t.s"),
        ".section .tdata,\"awT\",@progbits\n.globl x\nx: .long 1\n.text\n.globl f, g\n\
         f: leaq x@tlsdesc(%rip), %rax\n call *x@tlscall(%rax)\n ret\n\
         g: leaq ext@tlsdesc(%rip), %rax\n call *ext@tlscall(%rax)\n ret\n\
         .section .note.GNU-stack,\"\",@progbits\n",
    )
    .unwrap();
    ok("as", &["t.s", "-o", "t.o"], &dir);
    link(&dir, "ld", &["-shared", "-o", "t.so", "t.o"]);
    let dynamic = ok("readelf", &["-dW", "t.so"], &dir);
    assert!(dynamic.contains("TLSDESC_PLT"), "lazy descriptors expected:\n{dynamic}");
    let (start, size) = relro(&dir, "t.so");
    let relocations = ok("readelf", &["-rW", "t.so"], &dir);
    let descriptors: Vec<u64> = relocations
        .lines()
        .filter(|line| line.contains("R_X86_64_TLSDESC"))
        .map(|line| u64::from_str_radix(line.split_whitespace().next().unwrap(), 16).unwrap())
        .collect();
    assert_eq!(descriptors.len(), 2, "{relocations}");
    for descriptor in descriptors {
        assert!(
            !(start..start + size).contains(&descriptor),
            "lazy TLS descriptor at {descriptor:#x} lies in PT_GNU_RELRO [{start:#x}, {:#x}): the lazy resolver \
             of glibc <= 2.33 writes it after RELRO is read-only (GNU ld puts it in .got.plt)\n{relocations}",
            start + size
        );
    }
}

fn qemu_arm() -> Option<&'static str> {
    ["qemu-arm-static", "qemu-arm"]
        .into_iter()
        .find(|qemu| Command::new(qemu).arg("--version").output().is_ok_and(|out| out.status.success()))
}

/// Severity: wrong-output (run time: Bus error / wrong-state branch; category A).
/// Reference: the ARM ELF ABI defines `R_ARM_ABS32`, `R_ARM_REL32`,
/// `R_ARM_MOVW_ABS_NC`/`MOVT_ABS` and their Thumb forms as `(S + A) | T`,
/// where S is the symbol's address without the Thumb bit; GNU ld 2.44
/// (`elf32_arm_final_link_relocate`: `value += addend; if
/// (branch_type == ST_BRANCH_TO_THUMB) value |= 1`) writes `th+1` for
/// `.word th+1` against a Thumb function `th`, i.e. `th|1`.
/// Repro: ARM-state `ldr r3, 1f; mov lr, pc; bx r3; ... 1: .word th+1`
/// with `.thumb_func th: movs r0, #42; bx lr`, static `ld`: bald adds the
/// addend to the Thumb-bit address (`th + 2`), so `bx r3` enters `th+2` in
/// ARM state and the program dies with SIGBUS under qemu-arm; GNU ld's
/// output exits 42. Same root cause for `.word th+3` (bald `th+4`),
/// `.word th+1-.` (REL32) and `movw/movt #:lower16:th+1` (ARM and Thumb).
/// LLD 23 retains the incorrect state bit. Both Bald personalities use the ABI formula.
/// Pre-existing (not a regression); found probing the A34-TLSLAYOUT-07
/// repair's Thumb neighbours.
/// Offending function: crates/bald-output-apply-arm/src/lib.rs `apply`
/// (`R_ARM_ABS32 | R_ARM_TARGET1 => s + a`, with `s` already carrying the
/// Thumb bit; likewise the REL32 and MOVW/MOVT arms).
#[test]
fn gnu_arm_thumb_function_with_an_odd_addend_is_s_plus_a_or_t() {
    let Some(qemu) = qemu_arm() else {
        eprintln!("skipping: qemu-arm not found");
        return;
    };
    let dir = scratch("thumb-addend");
    std::fs::write(
        dir.join("w.s"),
        " .syntax unified\n .text\n .arm\n .globl _start\n_start:\n ldr r3, 1f\n mov lr, pc\n bx r3\n\
         mov r7, #1\n svc 0\n1: .word th+1\n .thumb\n .thumb_func\nth:\n movs r0, #42\n bx lr\n\
         .section .note.GNU-stack,\"\",%progbits\n",
    )
    .unwrap();
    ok("llvm-mc", &["-filetype=obj", "-triple", "armv7a-linux-gnueabihf", "w.s", "-o", "w.o"], &dir);
    for driver in ["ld", "ld.lld"] {
        link(&dir, driver, &["-static", "-o", "w", "w.o"]);
        let out = run(qemu, &["./w"], &dir);
        assert_eq!(out.status.code(), Some(42), "{driver}: odd addend lost the Thumb state bit");
    }
}

#[test]
fn arm_static_base_is_the_same_for_mov_group_and_word_relocations() {
    let Some(qemu) = qemu_arm() else {
        eprintln!("skipping: qemu-arm not found");
        return;
    };
    let dir = scratch("static-base");
    std::fs::write(
        dir.join("w.s"),
        ".syntax unified\n.arm\n.text\n.globl _start\n_start:\n\
         ldr r9, base\n\
         .reloc ., R_ARM_MOVW_BREL_NC, value\nmovw r0, #0\n\
         .reloc ., R_ARM_MOVT_BREL, value\nmovt r0, #0\n\
         .reloc ., R_ARM_ALU_SB_G0, value\nadd r1, r9, #0\n\
         add r0, r9, r0\ncmp r0, r1\nbne fail\n\
         ldr r2, offset\nadd r2, r9, r2\ncmp r0, r2\nbne fail\n\
         .reloc ., R_ARM_MOVW_BREL_NC, _start\nmovw r3, #0\n\
         .reloc ., R_ARM_MOVT_BREL, _start\nmovt r3, #0\ncmp r3, #0\nbne fail\n\
         ldr r0, [r0]\nb exit\nfail: mov r0, #99\nexit: mov r7, #1\nsvc #0\n\
         base: .word origin\n.reloc ., R_ARM_SBREL32, value\noffset: .word 0\n\
         .data\n.globl origin, value\norigin: .space 12\n\
         .section .more,\"aw\",%progbits\nvalue: .word 37\n\
         .section .note.GNU-stack,\"\",%progbits\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("layout.ld"),
        "PHDRS { code PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); }\n\
         SECTIONS { .text 0x10000 : { *(.text) } :code .data 0x20000 : { *(.data) } :data\n\
         .more : { *(.more) } :data }\n",
    )
    .unwrap();
    ok("llvm-mc", &["-filetype=obj", "-triple", "armv7a-linux-gnueabihf", "w.s", "-o", "w.o"], &dir);
    for driver in ["ld", "ld.lld"] {
        link(&dir, driver, &["-static", "-T", "layout.ld", "-o", "w", "w.o"]);
        let out = run(qemu, &["./w"], &dir);
        assert_eq!(out.status.code(), Some(37), "{driver}: static-base references disagree");
    }
}
