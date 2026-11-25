#![cfg(target_os = "linux")]
//! Round-34 audit of the RISC-V back end (rv64 and rv32, no relaxation or
//! attribute merging) against GNU ld 2.44 (riscv64 cross) and LLD 23.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_tools::{available, read_at_va};
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

fn tools() -> bool {
    have("llvm-mc") && have("llvm-readelf") && have("llvm-objdump")
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit34-riscv-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// bald under `name` (`ld.lld` or `ld`), so it takes that personality.
fn driver(dir: &Path, name: &str) -> PathBuf {
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    link
}

/// Assemble rv64gc code without linker-relaxation markers.
/// Whether the GNU ld at `linker` is of binutils `since` or later.
fn gnu_ld_since(linker: &Path, since: (u32, u32)) -> bool {
    let Ok(out) = Command::new(linker).arg("--version").output() else { return false };
    let text = String::from_utf8_lossy(&out.stdout);
    let first = text.lines().next().unwrap_or_default();
    let version = first.split_whitespace().last().unwrap_or_default();
    let mut parts = version.split('.').map(|part| part.parse::<u32>().unwrap_or(0));
    (parts.next().unwrap_or(0), parts.next().unwrap_or(0)) >= since
}

fn assemble(dir: &Path, name: &str, source: &str) -> PathBuf {
    let src = dir.join(format!("{name}.s"));
    std::fs::write(&src, source).unwrap();
    let obj = dir.join(format!("{name}.o"));
    let out = Command::new("llvm-mc")
        .args(["-filetype=obj", "-triple", "riscv64-linux-gnu", "-mattr=+c,-relax"])
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .output()
        .unwrap();
    assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

fn link(dir: &Path, flavor: &str, args: &[&str]) -> Output {
    Command::new(driver(dir, flavor)).current_dir(dir).env("BALD_CACHE", "0").args(args).output().unwrap()
}

fn linked(dir: &Path, flavor: &str, args: &[&str]) {
    let out = link(dir, flavor, args);
    assert!(out.status.success(), "bald as {flavor} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

fn tool(name: &str, args: &[&str], image: &Path) -> String {
    let out = Command::new(name).args(args).arg(image).output().unwrap();
    assert!(out.status.success(), "{name}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

/// A section's `(address, size)` from `readelf -S`.
fn section(image: &Path, name: &str) -> (u64, u64) {
    let text = tool("llvm-readelf", &["-S", "-W"], image);
    let line = text
        .lines()
        .find(|line| line.split_whitespace().any(|field| field == name))
        .unwrap_or_else(|| panic!("no {name} in {text}"));
    let fields: Vec<&str> = line.split(']').nth(1).unwrap().split_whitespace().collect();
    (u64::from_str_radix(fields[2], 16).unwrap(), u64::from_str_radix(fields[4], 16).unwrap())
}

/// Severity: wrong-output (accepts a link LLD refuses; rewrites the
/// instruction).
///
/// A34-RISCV-01. GNU ld rewrites an `auipc` (`R_RISCV_PCREL_HI20`) whose
/// target is beyond its ±2 GiB reach but within a `lui`'s into `lui` in a
/// position-dependent rv64 image (`riscv_zero_pcrel_hi_reloc`). LLD 23 has no
/// such rewrite: it reports "relocation R_RISCV_PCREL_HI20 out of range:
/// -1048575 is not in [-524288, 524287]". bald applies GNU's rewrite in
/// ld.lld mode too and links. Repro: `1: auipc a0, %pcrel_hi(t); addi a0,
/// a0, %pcrel_lo(1b)` linked with `-Ttext=0x100000000 --defsym t=0x1234`.
/// Offending code: `crates/bald-output-apply-riscv64/src/lib.rs`
/// `apply_section` (`lui_instead` is not gated on `!layout.lld`).
#[test]
fn a34_riscv_01_lld_mode_does_not_rewrite_an_out_of_reach_auipc_to_lui() {
    if !tools() {
        return;
    }
    let dir = scratch("lui-instead");
    assemble(&dir, "a", ".text\n.globl _start\n_start:\n1: auipc a0, %pcrel_hi(t)\n addi a0, a0, %pcrel_lo(1b)\n");
    let args = ["a.o", "-Ttext=0x100000000", "--defsym", "t=0x1234", "-o"];
    // GNU mode keeps GNU ld's rewrite.
    linked(&dir, "ld", &[&args[..], &["gnu"]].concat());
    let text = tool("llvm-objdump", &["-d", "--no-show-raw-insn"], &dir.join("gnu"));
    assert!(text.contains("lui\ta0, 0x1"), "{text}");
    let out = link(&dir, "ld.lld", &[&args[..], &["lld"]].concat());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success() && stderr.contains("out of range"), "LLD 23 refuses the auipc: {stderr}");
}

/// Severity: wrong-output (accepts an invalid link; the code computes the
/// load address plus a constant).
///
/// A34-RISCV-02. GNU mode `-shared`: an `auipc`/`addi` (`R_RISCV_PCREL_HI20`)
/// naming a default-visibility absolute symbol (`.set abs1, 0x100100` and
/// `.globl abs1` in another object) links, writing `abs1 - P`, which is wrong once the library
/// is loaded anywhere but 0. GNU ld 2.44 refuses ("relocation
/// R_RISCV_PCREL_HI20 against absolute symbol `abs1' can not be used when
/// making a shared object"), as bald already does for a hidden absolute
/// symbol and in a PIE. Offending code:
/// `crates/bald-reloc-scan-riscv64/src/lib.rs` `check_direct_binding`: the
/// GNU-local PCREL_HI20 path (`gnu_local_direct`) lets a preemptible
/// symbol through, and `absolute_global` only recognises non-preemptible
/// absolute symbols.
#[test]
fn a34_riscv_02_gnu_shared_pcrel_to_a_preemptible_absolute_symbol_is_refused() {
    if !tools() {
        return;
    }
    let dir = scratch("pcrel-abs-shared");
    // In another object, so the assembler cannot fold the absolute value.
    assemble(&dir, "a", ".text\n.globl f\nf:\n1: auipc a0, %pcrel_hi(abs1)\n addi a0, a0, %pcrel_lo(1b)\n ret\n");
    assemble(&dir, "b", ".globl abs1\n.set abs1, 0x100100\n");
    let out = link(&dir, "ld", &["-shared", "a.o", "b.o", "-o", "a.so"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success() && stderr.contains("abs1"), "GNU ld 2.44 refuses the link: {stderr}");
}

/// Severity: wrong-decision (valid link refused).
///
/// A34-RISCV-03. GNU mode `-pie`/`-shared`: a lone `%lo` (`R_RISCV_LO12_I`
/// `addi a0, a0, %lo(loc)`, `R_RISCV_LO12_S` `sw a0, %lo(gd)(a1)`) naming a
/// local or global data symbol is refused ("cannot be used in a
/// position-independent output"). GNU ld 2.44 (and 2.42) only refuse the
/// `%hi` half (`R_RISCV_HI20`); they link these, writing the link-time low
/// 12 bits (which a page-aligned load bias leaves unchanged), with no
/// dynamic relocation. (LLD 23 refuses, as ld.lld mode does.) Offending
/// code: `crates/bald-reloc-scan-riscv64/src/lib.rs` `scan` (the `HI20 |
/// LO12_I | LO12_S | ...` arm calls `Demands::absolute_field`, whose
/// `pic && moves()` refusal also applies to GNU mode's LO12).
#[test]
fn a34_riscv_03_gnu_pic_lone_lo12_links_with_link_time_low_bits() {
    if !tools() {
        return;
    }
    let dir = scratch("pic-lo12");
    assemble(
        &dir,
        "a",
        ".text\n.globl _start\n_start:\n addi a0, a0, %lo(loc)\n sw a0, %lo(gd)(a1)\n ret\n\
         .data\n.zero 0x10\nloc: .quad 0\n.globl gd\ngd: .quad 0\n",
    );
    for mode in ["-pie", "-shared"] {
        let out = link(&dir, "ld", &[mode, "a.o", "-o", "out"]);
        assert!(out.status.success(), "{mode}: GNU ld 2.44 links a lone %lo: {}", String::from_utf8_lossy(&out.stderr));
        let relocs = tool("llvm-readelf", &["-r", "-W"], &dir.join("out"));
        assert!(!relocs.contains("R_RISCV_LO12"), "{mode}: {relocs}");
    }
}

/// Severity: accepts-invalid (wrong-output).
///
/// A34-RISCV-04. GNU mode: an `R_RISCV_PCREL_LO12_I` whose symbol is a
/// section symbol with a non-zero addend (`.reloc ., R_RISCV_PCREL_LO12_I,
/// .text+4`) is resolved by looking up the HI20 at the section symbol's own
/// value and adding the addend to the value, silently pairing it with an
/// unrelated `auipc` at the section start. GNU ld 2.44 refuses it
/// ("dangerous relocation: %pcrel_lo section symbol with an addend").
/// Offending code: `crates/bald-output-apply-riscv64/src/lib.rs`
/// `apply_section` (`lo_value`), which never checks `STT_SECTION` in GNU
/// mode.
#[test]
fn a34_riscv_04_gnu_pcrel_lo12_against_a_section_symbol_with_an_addend_is_refused() {
    if !tools() {
        return;
    }
    let dir = scratch("pcrel-lo-section");
    assemble(
        &dir,
        "a",
        ".option norvc\n.text\n.globl _start\n_start:\n auipc a0, %pcrel_hi(var)\n auipc a1, %pcrel_hi(var+32)\n\
         .reloc ., R_RISCV_PCREL_LO12_I, .text+4\n addi a0, a0, 0\n.data\nvar: .zero 64\n",
    );
    let syms = tool("llvm-readelf", &["-r", "-W"], &dir.join("a.o"));
    assert!(syms.contains(".text + 4"), "the LO12 names the section symbol: {syms}");
    let out = link(&dir, "ld", &["a.o", "-o", "out"]);
    assert!(
        !out.status.success(),
        "GNU ld 2.44 refuses a %pcrel_lo section symbol with an addend: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn feature_note(value: u32) -> String {
    format!(
        ".section .note.gnu.property,\"a\",@note\n.p2align 3\n.word 4, 16, 5\n.asciz \"GNU\"\n\
         .word 0xc0000000, 4, {value}, 0\n"
    )
}

/// Severity: wrong-output (property note) and accepts-invalid.
///
/// A34-RISCV-05. ld.lld mode ignores LLD 23's RISC-V CFI options with a
/// "-z ... ignored" warning: `-z zicfiss=always` (LLD 23 sets
/// `GNU_PROPERTY_RISCV_FEATURE_1_CFI_SS` in the merged
/// `GNU_PROPERTY_RISCV_FEATURE_1_AND`, 1 -> 3) and `-z zicfiss-report=error`
/// / `-z zicfilp-unlabeled-report=error` (LLD 23 fails: "file does not have
/// GNU_PROPERTY_RISCV_FEATURE_1_CFI_SS property"). bald writes 1 and links.
/// Repro: two objects with a `.note.gnu.property` FEATURE_1_AND of 1
/// (CFI_LP_UNLABELED). Offending code: `crates/bald-args-parse-b/src/core.rs`
/// `-z` handling (these keywords fall through to `handle_z`'s "ignored")
/// and `crates/bald-gnu-properties/src/lib.rs` `merge` (no RISC-V report or
/// force options).
#[test]
fn a34_riscv_05_lld_mode_riscv_cfi_options_act_like_lld() {
    if !tools() {
        return;
    }
    let dir = scratch("zicfiss");
    assemble(&dir, "a", &format!("{}.text\n.globl _start\n_start: ret\n", feature_note(1)));
    assemble(&dir, "b", &format!("{}.text\n.globl g\ng: ret\n", feature_note(1)));
    linked(&dir, "ld.lld", &["-z", "zicfiss=always", "a.o", "b.o", "-o", "forced"]);
    // FEATURE_1_AND's type, size and value words, as `readelf -x` prints them.
    let notes = tool("llvm-readelf", &["-x", ".note.gnu.property"], &dir.join("forced"));
    assert!(notes.contains("000000c0 04000000 03000000"), "LLD 23 adds CFI_SS: {notes}");
    for report in ["zicfiss-report=error", "zicfilp-unlabeled-report=error"] {
        let lacking = if report.starts_with("zicfiss") { "a.o" } else { "c.o" };
        if lacking == "c.o" {
            assemble(&dir, "c", &format!("{}.text\n.globl h\nh: ret\n", feature_note(2)));
        }
        let out = link(&dir, "ld.lld", &["-z", report, lacking, "b.o", "-o", "reported"]);
        assert!(
            !out.status.success(),
            "-z {report}: LLD 23 refuses an input lacking the property: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

/// Severity: wrong-output (layout and symbol values, low).
///
/// A34-RISCV-06. GNU mode built-in layout without `-z separate-code` (the
/// RISC-V and AArch64 default; `-z noseparate-code` on x86): GNU ld's
/// `DATA_SEGMENT_END` re-runs `DATA_SEGMENT_ALIGN` without the
/// page-offset skew when that saves a common page (`lang_size_segment`:
/// `first = -base & (page-1)`, `last = end & (page-1)`, both non-zero, base
/// and end on different pages, `first + last <= page`). For a riscv64
/// static link of a 2-byte `.text`, 0x2000 bytes of `.data` and 0xf60 of
/// `.bss`, GNU ld 2.44 (and 2.42) put `.data` at 0x11000; bald keeps
/// 0x110b2, which also moves `__DATA_BEGIN__`, `__global_pointer$` and
/// `_end`. (bald does this re-run only for headerless x86 output,
/// A34-RAWFMT-14.) Offending code:
/// `crates/bald-layout-builtin-segments/src/lib.rs` (the
/// `page_saving_start` call is gated on `headerless` and x86).
#[test]
fn a34_riscv_06_gnu_data_segment_saves_a_page_like_lang_size_segment() {
    if !tools() {
        return;
    }
    let dir = scratch("page-saving");
    assemble(&dir, "a", ".text\n.globl _start\n_start: ret\n.data\n.zero 0x2000\n.bss\n.zero 0xf60\n");
    linked(&dir, "ld", &["a.o", "-o", "out"]);
    let image = dir.join("out");
    let (text, text_size) = section(&image, ".text");
    let (data, _) = section(&image, ".data");
    assert_eq!((text, text_size), (0x100b0, 2), "the inputs GNU ld 2.44 lays out");
    assert_eq!(data, 0x11000, "GNU ld 2.44 drops the skew to save a page");
}

/// Severity: wrong-decision (valid link refused).
///
/// A34-RISCV-07. ld.lld mode `-pie`: a `.quad` in `.rodata` naming a shared
/// library's data object or function is refused ("relocation R_RISCV_64
/// cannot be used against symbol `dv' in read-only section"). LLD 23 links
/// it as in a non-PIE: the object gets a copy relocation (`R_RISCV_COPY`)
/// and the function a canonical PLT entry, so no dynamic relocation touches
/// the read-only word. (The same refusal happens on x86-64 and AArch64;
/// LLD 23 links all three.) Offending code: the ld.lld-mode read-only word
/// path (`readonly_word_import` in `crates/bald-reloc-scan/src/lib.rs`,
/// used by `bald-reloc-scan-riscv64`'s `kind == Self::WORD` arm only when
/// not `shared`), which does not offer the import an address in a PIE.
#[test]
fn a34_riscv_07_lld_pie_readonly_word_to_a_library_symbol_uses_copy_and_canonical_plt() {
    if !tools() {
        return;
    }
    let dir = scratch("pie-rodata-import");
    assemble(
        &dir,
        "lib",
        ".text\n.globl f1\n.type f1,@function\nf1: ret\n.data\n.globl dv\n.type dv,@object\n.size dv,8\ndv: .quad 1\n",
    );
    assemble(&dir, "main", ".text\n.globl _start\n_start: ret\n.section .rodata\n.quad dv\n.quad f1\n");
    linked(&dir, "ld.lld", &["-shared", "lib.o", "-o", "lib.so"]);
    let out = link(&dir, "ld.lld", &["-pie", "main.o", "lib.so", "-o", "out"]);
    assert!(out.status.success(), "LLD 23 links it: {}", String::from_utf8_lossy(&out.stderr));
    let relocs = tool("llvm-readelf", &["-r", "-W"], &dir.join("out"));
    assert!(relocs.contains("R_RISCV_COPY") && relocs.contains("R_RISCV_JUMP_SLOT"), "{relocs}");
    assert!(!relocs.contains("R_RISCV_64 "), "{relocs}");
}

/// Every `auipc rd` followed by a load from `rd`: (auipc address, load
/// target). Read instruction bytes directly: objdump releases print either
/// individual bytes or a single little-endian instruction word.
fn auipc_load_targets(image: &Path) -> Vec<(u64, u64)> {
    let (address, size) = section(image, ".text");
    let bytes = read_at_va(image, address, size as usize);
    let mut insns = Vec::new();
    let mut at = 0;
    while at + 2 <= bytes.len() {
        if bytes[at] & 3 != 3 {
            at += 2;
            continue;
        }
        assert!(at + 4 <= bytes.len(), "truncated instruction at {at:#x}");
        let word = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
        insns.push((address + at as u64, word));
        at += 4;
    }
    let mut targets = Vec::new();
    for (i, &(address, word)) in insns.iter().enumerate() {
        if word & 0x7f != 0x17 {
            continue;
        }
        let rd = (word >> 7) & 0x1f;
        if let Some(&(_, load)) =
            insns[i + 1..].iter().find(|(_, insn)| insn & 0x7f == 0x03 && (insn >> 15) & 0x1f == rd)
        {
            let high = i64::from((word & 0xffff_f000) as i32);
            let low = i64::from((load as i32) >> 20);
            targets.push((address, address.wrapping_add_signed(high + low)));
        }
    }
    targets
}

/// The `r_offset` of the dynamic relocation of type `rtype` naming `symbol`.
fn dynamic_slot(image: &Path, rtype: &str, symbol: &str) -> u64 {
    let relocs = tool("llvm-readelf", &["-r", "-W"], image);
    let line = relocs
        .lines()
        .find(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            fields.get(2) == Some(&rtype) && fields.get(4) == Some(&symbol)
        })
        .unwrap_or_else(|| panic!("no {rtype} against {symbol}: {relocs}"));
    u64::from_str_radix(line.split_whitespace().next().unwrap(), 16).unwrap()
}

/// Severity: wrong-output (GNU mode: run-time crash; ld.lld mode: a
/// different GOT load than LLD's).
///
/// A34-RISCV-08. The addend of an `R_RISCV_TLSDESC_HI20`
/// (`%tlsdesc_hi(lv+8)`) is always added to the descriptor's GOT address,
/// and never to the TP-offset slot of a descriptor relaxed to initial-exec,
/// whatever the personality. bald's other TLS GOT high parts
/// (`TLS_GOT_HI20`, `TLS_GD_HI20`, `GOT_HI20`) follow each reference:
/// GNU ld drops the addend, LLD adds it (`G + A - P`). GNU ld 2.44 `-shared`
/// points the `auipc`/`ld` at `lv`'s descriptor itself; bald GNU mode points
/// 8 bytes into it, so the `ld a1` reads the descriptor's argument word and
/// the `jalr` jumps to it. LLD 23 relaxing `%tlsdesc_hi(ext+4)` of an
/// imported thread-local to initial-exec loads from `ext`'s
/// `R_RISCV_TLS_TPREL64` slot + 4; bald ld.lld mode loads from the slot.
/// Offending code: `crates/bald-output-apply-riscv64/src/lib.rs`
/// `apply_section`, the `TlsDescForm` computation before the first pass
/// (`Descriptor(slot + r_addend - p)` in both modes; `InitialExec(slot)`
/// without the addend).
#[test]
fn a34_riscv_08_tlsdesc_hi20_addends_follow_each_personality() {
    if !tools() {
        return;
    }
    let dir = scratch("tlsdesc-addend");
    assemble(&dir, "ext", ".section .tbss,\"awT\",@nobits\n.globl ext\next: .zero 16\n");
    assemble(
        &dir,
        "main",
        ".text\n.globl _start\n_start:\n\
         .La: auipc a0, %tlsdesc_hi(lv+8)\n ld a1, %tlsdesc_load_lo(.La)(a0)\n\
         addi a0, a0, %tlsdesc_add_lo(.La)\n jalr t0, 0(a1), %tlsdesc_call(.La)\n\
         .Lc: auipc a0, %tlsdesc_hi(ext+4)\n ld a1, %tlsdesc_load_lo(.Lc)(a0)\n\
         addi a0, a0, %tlsdesc_add_lo(.Lc)\n jalr t0, 0(a1), %tlsdesc_call(.Lc)\n\
         .section .tbss,\"awT\",@nobits\n.globl lv\nlv: .zero 16\n",
    );
    for (name, linker, lld) in [
        ("gnu-reference", PathBuf::from("riscv64-linux-gnu-ld"), false),
        ("gnu", driver(&dir, "ld"), false),
        ("lld-reference", reference_lld_path(Flavor::LdLld), true),
        ("lld", driver(&dir, "ld.lld"), true),
    ] {
        if name == "gnu-reference" && !available("riscv64-linux-gnu-ld") {
            eprintln!("skipping GNU reference row: riscv64-linux-gnu-ld unavailable");
            continue;
        }
        // RISC-V TLS descriptors came after binutils 2.42, whose ld crashes on them.
        if name == "gnu-reference" && !gnu_ld_since(&linker, (2, 44)) {
            eprintln!("skipping GNU reference row: riscv64-linux-gnu-ld predates 2.44's TLS descriptors");
            continue;
        }
        let mut previous = None;
        let library = format!("{name}-ext.so");
        let output = format!("{name}-out");
        for cache in [PathBuf::from("0"), dir.join(format!("{name}-cache"))] {
            for _ in 0..2 {
                let run = |args: &[&str]| {
                    let out = Command::new(&linker)
                        .current_dir(&dir)
                        .env("BALD_PERSONALITY", if lld { "lld" } else { "gnu" })
                        .env("BALD_CACHE", &cache)
                        .args(args)
                        .output()
                        .unwrap();
                    assert!(out.status.success(), "{name} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
                };
                if lld {
                    run(&["-shared", "ext.o", "-o", &library]);
                    run(&["main.o", &library, "-o", &output]);
                } else {
                    run(&["-shared", "main.o", "-o", &output]);
                }
                let image = dir.join(&output);
                let loads = auipc_load_targets(&image);
                let slot = if lld {
                    let slot = dynamic_slot(&image, "R_RISCV_TLS_TPREL64", "ext");
                    assert_eq!(loads.len(), 1, "{name}: one initial-exec load: {loads:x?}");
                    assert_eq!(loads[0].1, slot + 4, "{name}: initial-exec slot plus addend");
                    slot
                } else {
                    let slot = dynamic_slot(&image, "R_RISCV_TLSDESC", "lv");
                    let ext = dynamic_slot(&image, "R_RISCV_TLSDESC", "ext");
                    assert_eq!(loads.len(), 2, "{name}: two descriptor loads: {loads:x?}");
                    assert_eq!(loads[0].1, slot, "{name}: GNU drops lv's descriptor addend");
                    assert_eq!(loads[1].1, ext, "{name}: GNU drops ext's descriptor addend");
                    slot
                };
                let (text_address, text_size) = section(&image, ".text");
                let current = (
                    slot,
                    loads,
                    read_at_va(&image, text_address, text_size as usize),
                    read_at_va(&image, slot, if lld { 8 } else { 16 }),
                );
                if let Some(previous) = &previous {
                    assert_eq!(&current, previous, "{name}: cold and cached instructions, targets and slot bytes");
                }
                previous = Some(current);
            }
        }
    }
}
