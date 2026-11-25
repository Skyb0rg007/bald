#![cfg(target_os = "linux")]
//! Round-34 audit of 32-bit ARM ELF linking (ARM32): PLT/GOT forms,
//! GOT-relative and group relocations, IFUNC, TLS, `--fix-v4bx`, static and
//! static-PIE images, in both personalities, against GNU ld 2.44
//! (`arm-linux-gnueabihf-ld`) and LLD 23. Inputs are assembled with
//! `llvm-mc`; outputs are read with `llvm-readelf`/`llvm-objdump`.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit34-arm32-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// `ld` (GNU personality) or `ld.lld` (LLD personality) naming bald.
fn driver(dir: &Path, name: &str) -> PathBuf {
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    link
}

fn assemble_for(dir: &Path, triple: &str, name: &str, source: &str) -> PathBuf {
    let src = dir.join(format!("{name}.s"));
    std::fs::write(&src, format!(" .syntax unified\n{source}\n .section .note.GNU-stack,\"\",%progbits\n")).unwrap();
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

fn assemble(dir: &Path, name: &str, source: &str) -> PathBuf {
    assemble_for(dir, "armv7a-linux-gnueabihf", name, source)
}

fn link_as(dir: &Path, personality: &str, args: &[&str]) -> Output {
    Command::new(driver(dir, personality)).current_dir(dir).env("BALD_CACHE", "0").args(args).output().unwrap()
}

fn linked_as(dir: &Path, personality: &str, args: &[&str]) {
    let out = link_as(dir, personality, args);
    assert!(out.status.success(), "bald as {personality} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

fn tool(name: &str, args: &[&str], image: &Path) -> String {
    let out = Command::new(name).args(args).arg(image).output().unwrap();
    assert!(out.status.success(), "{name}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

/// The 32-bit words of one function as `llvm-objdump -d` prints ARM code
/// (each word most significant byte first).
fn arm_words(image: &Path, function: &str) -> Vec<u32> {
    let dump = tool("llvm-objdump", &["-d", "--triple=armv7a-linux-gnueabihf"], image);
    let header = format!("<{function}>:");
    let mut inside = false;
    let mut words = Vec::new();
    for line in dump.lines() {
        if line.ends_with(&header) {
            inside = true;
            continue;
        }
        if inside {
            let Some((addr, rest)) = line.split_once(':') else { break };
            if addr.trim().is_empty() || !addr.trim().bytes().all(|b| b.is_ascii_hexdigit()) {
                break;
            }
            let hex: String = rest.split_whitespace().take(4).collect();
            let bytes: Vec<u8> = (0..4).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()).collect();
            words.push(u32::from_be_bytes(bytes.try_into().unwrap()));
        }
    }
    words
}

/// The `Flg` column `llvm-readelf -S` prints for a section.
fn section_flags(image: &Path, section: &str) -> Option<String> {
    let headers = tool("llvm-readelf", &["-S", "-W"], image);
    headers.lines().find_map(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let at = fields.iter().position(|field| *field == section)?;
        // Name Type Address Off Size ES Flg ...
        fields.get(at + 6).map(|flags| (*flags).to_owned())
    })
}

/// Severity: wrong-output (runtime crash on ARMv4: `bx` is undefined there).
/// Reference: GNU ld (`elf32_arm_final_link_relocate`, `R_ARM_V4BX`) under
/// `--fix-v4bx-interworking` sends each marked `bx rN` to a `__bx_rN` glue
/// stub, except `bx pc`, which it rewrites as for `--fix-v4bx`: condition
/// and Rm kept, `mov pc, pc` (`e1a0f00f`). GNU ld 2.44: `bx pc` →
/// `e1a0f00f`, `bx r3` → `b __bx_r3`.
/// Repro: `.reloc ., R_ARM_V4BX; bx pc` and `.reloc ., R_ARM_V4BX; bx r3`
/// (gas `--fix-v4bx` output), `ld --fix-v4bx-interworking`; bald keeps
/// `e12fff1f` (`bx pc`).
/// Offender: crates/bald-output-apply/src/arch.rs `apply_arm` (`fix_v4bx`
/// only for `FixV4bx::Rewrite`) with bald-arm-a8 `is_v4bx_site` leaving
/// `bx pc` out of the glue sites, so nothing rewrites it.
#[test]
fn a34_arm32_01_fix_v4bx_interworking_rewrites_bx_pc() {
    let dir = scratch("v4bx");
    assemble_for(
        &dir,
        "armv4t-linux-gnueabi",
        "a",
        " .text\n .globl _start\n_start:\n .reloc ., R_ARM_V4BX\n bx pc\n nop\n .reloc ., R_ARM_V4BX\n bx r3\n",
    );
    linked_as(&dir, "ld", &["--fix-v4bx-interworking", "a.o", "-o", "a.out"]);
    let words = arm_words(&dir.join("a.out"), "_start");
    assert_eq!(words.first(), Some(&0xe1a0_f00f), "bx pc must become mov pc, pc: {words:x?}");
    // `bx r3` goes to its glue: a B (cond AL, opcode 1010).
    assert_eq!(words.get(2).map(|word| word >> 24), Some(0xea), "bx r3 must branch to its glue: {words:x?}");
}

/// Severity: wrong-output (low: section and segment flags).
/// Reference: GNU ld 2.44 and LLD 23 always make `.got` a writable
/// (`SHF_ALLOC | SHF_WRITE`) data section, in a static executable too (GNU in
/// the RW LOAD; LLD in the RW LOAD, under RELRO in a dynamic image).
/// Repro: `ldr r0, [pc, r0]` with `.word x(GOT_PREL)`, `ld a.o` (static,
/// no libraries): GNU/LLD `.got ... WA`; bald writes `.got ... A` first in
/// the `R E` text segment (both personalities; AArch64 likewise).
/// Offender: crates/bald-layout-dyn-got/src/lib.rs `configure_got_section`
/// (`if dynamic || toc { SHF_ALLOC | SHF_WRITE } else { SHF_ALLOC }`).
#[test]
fn a34_arm32_02_static_executable_got_is_writable() {
    let dir = scratch("got");
    assemble(
        &dir,
        "a",
        " .text\n .globl _start\n .type _start,%function\n_start:\n ldr r0, 1f\n2: ldr r0, [pc, r0]\n bx lr\n\
         1: .word x(GOT_PREL) + (. - 2b - 8)\n .data\n .globl x\nx: .word 5\n",
    );
    for personality in ["ld", "ld.lld"] {
        let out = format!("a-{personality}.out");
        linked_as(&dir, personality, &["a.o", "-o", &out]);
        let flags = section_flags(&dir.join(&out), ".got").expect(".got");
        assert!(flags.contains('W'), "{personality}: static .got is {flags:?}, GNU ld and LLD make it WA");
    }
}

/// Severity: wrong-output (low: an extra resolver call at startup and an
/// unused `.iplt`).
/// Reference: GNU ld 2.44 (`elf32_arm_allocate_dynrelocs` and the x86/RISC-V
/// equivalents) gives a local IFUNC named only by a data word in PIC output
/// one `R_ARM_IRELATIVE` on that word and no PLT entry; LLD 23 likewise has
/// one IRELATIVE.
/// Repro: `.type ifn,%gnu_indirect_function; ifn: bx lr` and `.data; .word
/// ifn`; `ld -pie a.o` (or `-shared`): GNU one IRELATIVE, no `.iplt`; bald
/// two IRELATIVE (the word's and an `.igot` slot's) plus a 16-byte `.iplt`
/// nothing calls. x86-64, i386 and RISC-V GNU mode do the same.
/// Offender: the GNU-mode IFUNC demand for an absolute data word in PIC
/// output (bald-reloc-scan-loop `absolute_word` → IPLT slot), kept because
/// crates/bald-output-apply/src/arch.rs looks the resolver up through
/// `layout.iplt.slots`.
#[test]
fn a34_arm32_03_pic_data_word_to_local_ifunc_has_one_irelative() {
    let dir = scratch("ifunc");
    assemble(
        &dir,
        "a",
        " .text\n .globl _start\n .type _start,%function\n_start: bx lr\n .type ifn,%gnu_indirect_function\n\
         ifn: bx lr\n .data\n .word ifn\n",
    );
    for mode in ["-pie", "-shared"] {
        linked_as(&dir, "ld", &[mode, "a.o", "-o", "a.out"]);
        let relocs = tool("llvm-readelf", &["-r", "-W"], &dir.join("a.out"));
        let count = relocs.lines().filter(|line| line.contains("R_ARM_IRELATIVE")).count();
        assert_eq!(count, 1, "{mode}: GNU ld has one IRELATIVE (the word's):\n{relocs}");
        assert_eq!(section_flags(&dir.join("a.out"), ".iplt"), None, "{mode}: GNU ld makes no .iplt");
    }
}

/// `(binding, visibility)` of a `.symtab` entry, as `llvm-readelf -s` prints.
fn symtab_entry(image: &Path, name: &str) -> Option<(String, String)> {
    let symbols = tool("llvm-readelf", &["-s", "-W"], image);
    symbols.lines().find_map(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        // Num: Value Size Type Bind Vis Ndx Name
        (fields.len() == 8 && fields[7] == name).then(|| (fields[4].to_owned(), fields[5].to_owned()))
    })
}

/// Severity: wrong-output (low, `.symtab` metadata).
/// Reference: GNU ld's default scripts define `__exidx_start`/`__exidx_end`
/// around `.ARM.exidx` and `__rel_iplt_start`/`__rel_iplt_end` around
/// `.rel.iplt` with `PROVIDE_HIDDEN`, so GNU ld 2.44 writes them `LOCAL
/// DEFAULT` in `.symtab`, as it (and bald) do `__init_array_start`.
/// Repro: a static `ld` link of an object naming all three; bald writes
/// `GLOBAL DEFAULT __exidx_start` and `GLOBAL HIDDEN __rel_iplt_start`
/// (x86-64's `__rela_iplt_start` likewise).
/// Offender: crates/bald-layout-assign-values/src/lib.rs (the GNU-mode list
/// of local linker-defined names; bald-elf-reserved-symbols `local_symbol`).
#[test]
fn a34_arm32_04_gnu_provide_hidden_bounds_are_local() {
    let dir = scratch("bounds");
    assemble(
        &dir,
        "a",
        " .text\n .globl _start\n .type _start,%function\n_start:\n ldr r0, =__exidx_start\n ldr r1, =__exidx_end\n\
         ldr r2, =__rel_iplt_start\n ldr r3, =__init_array_start\n bx lr\n",
    );
    linked_as(&dir, "ld", &["a.o", "-o", "a.out"]);
    let image = dir.join("a.out");
    for name in ["__exidx_start", "__exidx_end", "__rel_iplt_start", "__init_array_start"] {
        let entry = symtab_entry(&image, name).unwrap_or_else(|| panic!("{name} is not in .symtab"));
        assert_eq!(entry, ("LOCAL".to_owned(), "DEFAULT".to_owned()), "{name}");
    }
}

/// Severity: wrong-output (low: `--emit-relocs` records lose their symbol).
/// Reference: GNU ld 2.44 (and LLD 23) keep a strong undefined symbol that
/// `--warn-unresolved-symbols`, `--unresolved-symbols=ignore-*` or
/// `--noinhibit-exec` let through in `.symtab` (`GLOBAL UND`) when
/// `--emit-relocs` records name it, and those records keep its index.
/// (Without `--emit-relocs` GNU ld leaves it out of a static `.symtab`, as
/// bald does.)
/// Repro: `bl undef_f; .word undef_d`, `ld --emit-relocs
/// --unresolved-symbols=ignore-all a.o`: GNU `R_ARM_CALL undef_f`,
/// `R_ARM_ABS32 undef_d`; bald writes both against symbol 0 and drops the
/// names (GNU mode only; x86-64 likewise).
/// Offender: crates/bald-layout-assign-values/src/lib.rs `resolve_general`
/// (`Definition::WeakUndef` arm: a strong-referenced name is dropped from a
/// GNU-mode `.symtab` unless a dynamic relocation needs it; emitted
/// relocations are not considered).
#[test]
fn a34_arm32_05_emit_relocs_keep_allowed_undefined_symbols() {
    let dir = scratch("emit-undef");
    assemble(&dir, "a", " .text\n .globl _start\n_start: bl undef_f\n .word undef_d\n");
    for option in ["--unresolved-symbols=ignore-all", "--warn-unresolved-symbols"] {
        linked_as(&dir, "ld", &["--emit-relocs", option, "a.o", "-o", "a.out"]);
        let relocs = tool("llvm-readelf", &["-r", "-W"], &dir.join("a.out"));
        for name in ["undef_f", "undef_d"] {
            assert!(
                relocs.lines().any(|line| line.contains("R_ARM_") && line.trim_end().ends_with(name)),
                "{option}: no emitted relocation names {name}:\n{relocs}"
            );
        }
    }
}
