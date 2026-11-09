#![cfg(target_os = "linux")]
//! Round-34 audit of i386 ELF (I386): PIC through `%ebx`, GOT32/GOT32X,
//! PLT forms, TLS models and their relaxations, against GNU ld 2.44
//! (`i686-linux-gnu-ld`) and LLD 23.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit34-i386-{name}-{}", std::process::id()));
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

fn assemble_with(dir: &Path, name: &str, flags: &[&str], source: &str) -> PathBuf {
    let src = dir.join(format!("{name}.s"));
    std::fs::write(&src, format!("{source}\n.section .note.GNU-stack,\"\",@progbits\n")).unwrap();
    let obj = dir.join(format!("{name}.o"));
    let out = Command::new("as").arg("--32").args(flags).arg(&src).arg("-o").arg(&obj).output().unwrap();
    assert!(out.status.success(), "as: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

fn assemble(dir: &Path, name: &str, source: &str) -> PathBuf {
    assemble_with(dir, name, &[], source)
}

fn link_as(dir: &Path, personality: &str, args: &[&str]) -> Output {
    Command::new(driver(dir, personality))
        .current_dir(dir)
        .env("BALD_CACHE", "0")
        .arg("-m")
        .arg("elf_i386")
        .args(args)
        .output()
        .unwrap()
}

fn linked_as(dir: &Path, personality: &str, args: &[&str]) {
    let out = link_as(dir, personality, args);
    assert!(out.status.success(), "bald as {personality} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

fn linked(dir: &Path, args: &[&str]) {
    linked_as(dir, "ld", args);
}

fn tool(name: &str, args: &[&str], image: &Path) -> String {
    let out = Command::new(name).args(args).arg(image).output().unwrap();
    assert!(out.status.success(), "{name}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

/// `objdump -d` of one function: its instructions' raw bytes, one string
/// (space-separated hex) per instruction.
fn function_bytes(image: &Path, function: &str) -> Vec<String> {
    let dump = tool("objdump", &["-d", "-w"], image);
    let header = format!("<{function}>:");
    let mut inside = false;
    let mut bytes = Vec::new();
    for line in dump.lines() {
        if line.ends_with(&header) {
            inside = true;
            continue;
        }
        if inside {
            let mut fields = line.split('\t');
            let (Some(addr), Some(raw)) = (fields.next(), fields.next()) else { break };
            if !addr.trim().trim_end_matches(':').bytes().all(|b| b.is_ascii_hexdigit()) {
                break;
            }
            bytes.push(raw.trim().to_owned());
        }
    }
    bytes
}

const GOT_SETUP: &str = "call 9f\n9: pop %ebx\n addl $_GLOBAL_OFFSET_TABLE_+[.-9b], %ebx\n";

/// Severity: wrong-output (low: a GOT load and slot GNU ld removes).
/// Reference: GNU ld (bfd `elf_i386_tls_transition`/`relocate_section`)
/// relaxes `@gottpoff` (`R_386_TLS_IE_32`) against an executable's own
/// thread-local to local-exec: `movl x@gottpoff(%ebx), %reg` becomes
/// `movl $x@tpoff, %reg` (`c7 c0+r`) and `subl x@gottpoff(%ebx), %reg`
/// becomes `subl $x@tpoff, %reg` (`81 e8+r`), with no GOT slot, in `-no-pie`
/// and `-pie` alike (GNU ld 2.44 `i686-linux-gnu-ld`; LLD 23 does not
/// implement `R_386_TLS_IE_32`). The `@gotntpoff` (`R_386_TLS_GOTIE`) forms
/// already relax in bald.
/// Repro: `movl x@gottpoff(%ebx), %ecx; subl x@gottpoff(%ebx), %eax` with `x`
/// in this object's `.tbss`; `ld -m elf_i386 a.o` → GNU `c7 c1 04 00 00 00`,
/// `81 e8 04 00 00 00`; bald keeps `8b 8b <slot>` / `2b 83 <slot>`.
/// Offender: crates/bald-reloc-scan-i386/src/lib.rs (`R_386_TLS_IE_32` always
/// takes a `NegTpOff` slot; only `TLS_IE`/`TLS_GOTIE` reach `ie_relaxable`)
/// and bald-output-apply-i386 (no IE_32 rewrite).
#[test]
fn a34_i386_01_gottpoff_relaxes_to_local_exec_in_executables() {
    let dir = scratch("ie32");
    assemble(
        &dir,
        "a",
        &format!(
            ".globl _start\n_start:\n {GOT_SETUP} movl x@gottpoff(%ebx), %ecx\n subl x@gottpoff(%ebx), %eax\n ret\n\
             .section .tbss,\"awT\",@nobits\n.zero 8\n.globl x\nx: .zero 4\n"
        ),
    );
    for mode in ["-no-pie", "-pie"] {
        linked(&dir, &[mode, "a.o", "-o", "out"]);
        let code = function_bytes(&dir.join("out"), "_start");
        assert!(code.iter().any(|insn| insn == "c7 c1 04 00 00 00"), "{mode}: {code:?}");
        assert!(code.iter().any(|insn| insn == "81 e8 04 00 00 00"), "{mode}: {code:?}");
    }
}

/// Severity: wrong-output (low: dynamic TLS records and a `___tls_get_addr`
/// call GNU ld removes).
/// Reference: GNU ld's x86 back ends merge a symbol's TLS models
/// (`elf_x86_64`/`elf_i386` `check_relocs` record "IE at least once"): in a
/// `-shared` library, a GD (`@tlsgd` + `___tls_get_addr`) or TLS-descriptor
/// (`@tlsdesc`/`@tlscall`) access of a symbol that is also accessed with
/// `@gotntpoff` relaxes to initial-exec, sharing the `R_386_TLS_TPOFF` slot
/// (GNU ld 2.44 `i686-linux-gnu-ld -shared`: no `DTPMOD32`/`DTPOFF32`/
/// `TLS_DESC`, `movl %gs:0,%eax; addl x@gotntpoff(%ebx),%eax`). This is the
/// i386 half of A34-GNUOPTS-17, whose repair covers x86-64 only.
/// Repro: `leal x@tlsgd(,%ebx,1),%eax; call ___tls_get_addr@PLT; leal
/// y@tlsdesc(%ebx),%eax; call *y@tlscall(%eax); movl x@gotntpoff(%ebx),%eax;
/// movl y@gotntpoff(%ebx),%eax`; `ld -m elf_i386 -shared` → bald keeps
/// `R_386_TLS_DTPMOD32`/`DTPOFF32 x`, `R_386_TLS_DESC y` and the call.
/// Offender: crates/bald-reloc-scan-i386/src/lib.rs (`R_386_TLS_GD` /
/// `R_386_TLS_GOTDESC if shared` arms take no account of IE uses).
#[test]
fn a34_i386_02_shared_gd_and_desc_relax_to_ie_when_ie_is_used() {
    let dir = scratch("gdie");
    assemble(&dir, "t", ".globl ___tls_get_addr\n.type ___tls_get_addr,@function\n___tls_get_addr: ret\n");
    linked(&dir, &["-shared", "t.o", "-soname", "libt.so", "-o", "libt.so"]);
    assemble(
        &dir,
        "g",
        ".globl f\nf:\n leal x@tlsgd(,%ebx,1), %eax\n call ___tls_get_addr@PLT\n leal y@tlsdesc(%ebx), %eax\n \
         call *y@tlscall(%eax)\n movl x@gotntpoff(%ebx), %eax\n movl y@gotntpoff(%ebx), %eax\n ret\n\
         .section .tdata,\"awT\",@progbits\n.globl x, y\nx: .long 1\ny: .long 2\n",
    );
    linked(&dir, &["-shared", "g.o", "libt.so", "-o", "out.so"]);
    let relocs = tool("readelf", &["-r", "-W"], &dir.join("out.so"));
    assert!(!relocs.contains("DTPMOD32") && !relocs.contains("DTPOFF32") && !relocs.contains("TLS_DESC"), "{relocs}");
    let code = function_bytes(&dir.join("out.so"), "f");
    assert_eq!(code.first().map(String::as_str), Some("65 a1 00 00 00 00"), "{code:?}");
}

/// Severity: wrong-output (a GOT load the assembler marked as not
/// relaxable is rewritten).
/// Reference: GNU ld relaxes only `R_386_GOT32X` (bfd `elf_i386_scan_relocs`
/// calls `elf_i386_convert_load_reloc` for `r_type == R_386_GOT32X`); an
/// `R_386_GOT32` load (from `as -mrelax-relocations=no`, or an assembler
/// that predates GOT32X) keeps reading its GOT slot in every output (GNU ld
/// 2.44: `8b 83 <slot>` plus the slot's `R_386_RELATIVE` in a PIE). LLD 23
/// also leaves GOT32 `mov` alone in a PIE, as does bald's ld.lld mode.
/// Repro: `as --32 -mrelax-relocations=no` of `movl x@GOT(%ebx), %eax`, `x`
/// defined here; `ld -m elf_i386 -pie` → bald writes `8d 83` (`leal
/// x@GOTOFF(%ebx)`).
/// Offender: crates/bald-elf-i386/src/lib.rs `got32_use` (`based && opcode
/// == 0x8b` returns `Lea` for any `kind`).
#[test]
fn a34_i386_03_got32_without_x_is_not_relaxed() {
    let dir = scratch("got32");
    assemble_with(
        &dir,
        "a",
        &["-mrelax-relocations=no"],
        &format!(".globl _start\n_start:\n {GOT_SETUP} movl x@GOT(%ebx), %eax\n ret\n.data\n.globl x\nx: .long 1\n"),
    );
    let relocs = tool("readelf", &["-r", "-W"], &dir.join("a.o"));
    assert!(relocs.contains("R_386_GOT32 ") && !relocs.contains("GOT32X"), "{relocs}");
    for mode in ["-pie", "-no-pie"] {
        linked(&dir, &[mode, "a.o", "-o", "out"]);
        let code = function_bytes(&dir.join("out"), "_start");
        assert!(code.iter().any(|insn| insn.starts_with("8b 83")), "{mode}: {code:?}");
    }
}

/// Severity: wrong-code (the relaxed instruction computes a different value).
/// Reference: GNU ld relaxes an `R_386_GOT32X` only when its addend is 0
/// (bfd `elf_i386_convert_load_reloc`: "Addend for R_386_GOT32X relocations
/// must be 0"): `movl x@GOT+4(%ebx), %eax` loads the word 4 bytes past `x`'s
/// slot, so it stays a load (GNU ld 2.44: `8b 83`, `-pie` and `-no-pie`;
/// LLD 23 and bald's ld.lld mode also keep the load). bald's GNU mode turns
/// it into `leal (x+4)@GOTOFF(%ebx), %eax` (PIE) or `movl $x+4, %eax`
/// (non-PIE): the address 4 past `x`, not the GOT word.
/// Repro: `movl x@GOT+4(%ebx), %eax` with `x` in `.data`; `ld -m elf_i386
/// -pie` → bald `8d 83`.
/// Offender: crates/bald-output-apply-i386/src/site.rs `apply_site` (relaxed
/// target `site.symbol + site.addend`) / crates/bald-elf-i386 `got32_use`
/// (no addend check).
#[test]
fn a34_i386_04_got32x_with_an_addend_is_not_relaxed() {
    let dir = scratch("got32xadd");
    assemble(
        &dir,
        "a",
        &format!(
            ".globl _start\n_start:\n {GOT_SETUP} movl x@GOT+4(%ebx), %eax\n movl y@GOT(%ebx), %ecx\n ret\n\
             .data\n.globl x, y\nx: .long 1\ny: .long 2\n"
        ),
    );
    let relocs = tool("readelf", &["-r", "-W"], &dir.join("a.o"));
    assert!(relocs.contains("R_386_GOT32X"), "{relocs}");
    for mode in ["-pie", "-no-pie"] {
        linked(&dir, &[mode, "a.o", "-o", "out"]);
        let code = function_bytes(&dir.join("out"), "_start");
        let load = code
            .iter()
            .find(|insn| insn.starts_with("8b 83") || insn.starts_with("8d 83") || insn.starts_with("c7 c0"));
        assert!(load.is_some_and(|insn| insn.starts_with("8b 83")), "{mode}: {code:?}");
    }
}
