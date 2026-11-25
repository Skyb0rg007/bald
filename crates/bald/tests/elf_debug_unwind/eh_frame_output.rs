#![cfg(target_os = "linux")]
//! Round-34 audit of unwind-table output (`.eh_frame`, `.eh_frame_hdr`)
//! against GNU ld 2.42/2.44 and ld.lld 23 (UNWIND).

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit34-unwind-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// bald under `name` (`ld` or `ld.lld`), so it takes that personality.
fn driver(dir: &Path, name: &str) -> PathBuf {
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    link
}

fn assemble(dir: &Path, name: &str, source: &str) -> PathBuf {
    let src = dir.join(format!("{name}.s"));
    std::fs::write(&src, format!("{source}\n.section .note.GNU-stack,\"\",@progbits\n")).unwrap();
    let obj = dir.join(format!("{name}.o"));
    let out = Command::new("llvm-mc")
        .args(["-filetype=obj", "-triple", "x86_64-linux-gnu"])
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .output()
        .unwrap();
    assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

/// Run bald as `personality` with the reuse cache off.
fn link(dir: &Path, personality: &str, args: &[&str]) -> Output {
    Command::new(driver(dir, personality)).current_dir(dir).env("BALD_CACHE", "0").args(args).output().unwrap()
}

fn linked(dir: &Path, personality: &str, args: &[&str]) -> Output {
    let out = link(dir, personality, args);
    assert!(out.status.success(), "bald as {personality} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    out
}

/// `(pc_begin, pc_end)` of every FDE in the image's `.eh_frame`.
fn fdes(image: &Path) -> Vec<(u64, u64)> {
    let out = Command::new("readelf").arg("--debug-dump=frames").arg(image).output().unwrap();
    assert!(out.status.success(), "readelf: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .filter(|line| line.contains(" FDE "))
        .filter_map(|line| {
            let (low, high) = line.split_once("pc=")?.1.split_once("..")?;
            Some((u64::from_str_radix(low.trim(), 16).ok()?, u64::from_str_radix(high.trim(), 16).ok()?))
        })
        .collect()
}

/// A CIE (code alignment 1, data alignment -8, return column 16) with
/// `augmentation`, `version` and FDE pointer encoding `encoding`, then one
/// FDE per `(pc_begin expression, range)` written with `directive`.
fn raw_eh_frame(version: u8, augmentation: &str, encoding: u8, directive: &str, fdes: &[(&str, u32)]) -> String {
    let mut text = format!(
        "\t.section .eh_frame,\"a\",@unwind\ncie:\t.long 1f-0f\n0:\t.long 0\n\t.byte {version}\n\
         \t.asciz \"{augmentation}\"\n\t.uleb128 1\n\t.sleb128 -8\n\t.byte 16\n\t.uleb128 1\n\
         \t.byte {encoding}\n\t.byte 0x0c,7,8,0x90,1\n\t.balign 8\n1:\n"
    );
    for (index, (pc, range)) in fdes.iter().enumerate() {
        text += &format!(
            "\t.long 3{index}f-2{index}f\n2{index}:\t.long 2{index}b-cie\n\t{directive} {pc}\n\t{directive} {range}\n\
             \t.uleb128 0\n\t.balign 4\n3{index}:\n"
        );
    }
    text
}

/// Severity: wrong-output (low: a dead record in `.eh_frame`).
/// Reference: GNU ld 2.42 and 2.44 remove an FDE whose address range is
/// zero (`f: .cfi_startproc` / `.cfi_endproc` with no code) from the output
/// `.eh_frame`; only the non-empty FDEs remain.
/// Repro: `_start` (1 byte, FDE) plus an empty `f` in `.text.z` → GNU: 1
/// FDE; bald GNU mode: 2, the second covering `f..f`. The header table
/// already skips it, so this is bytes only.
/// Offender: `crates/bald-eh-frame/src/lib.rs` `parse_records` (empty
/// ranges are only detected for LLD's aliased-row count, never dropped).
#[test]
fn gnu_drops_zero_length_fdes() {
    let dir = scratch("zerolen");
    assemble(
        &dir,
        "z",
        ".text\n.globl _start\n_start:\n.cfi_startproc\nnop\n.cfi_endproc\n\
         .section .text.z,\"ax\",@progbits\nf:\n.cfi_startproc\n.cfi_endproc\n",
    );
    linked(&dir, "ld", &["z.o", "-o", "out", "--eh-frame-hdr"]);
    let records = fdes(&dir.join("out"));
    assert!(!records.is_empty());
    assert!(records.iter().all(|&(low, high)| high > low), "zero-length FDE kept: {records:x?}");
}

/// Severity: wrong-output (accepts a link GNU ld refuses).
/// Reference: GNU ld 2.42 and 2.44 build `.eh_frame_hdr`'s table only as
/// datarel|sdata4; an FDE whose pc_begin is more than 2 GiB from the header
/// fails the link (".eh_frame_hdr entry overflow", "final link failed: bad
/// value"). LLD switches to a datarel|sdata8 table; bald does that in GNU
/// mode too.
/// Repro: FDEs with pcrel|sdata8 pc_begin for `_start` (0x400000) and `far`
/// (0x900000000 by script) → GNU: error; bald GNU mode: links, table
/// encoding 0x3c.
/// Offender: `.eh_frame_hdr` table encoding choice (bald-eh-frame /
/// bald-output-apply-eh header writer) is not personality-dependent.
#[test]
fn gnu_refuses_eh_frame_hdr_entry_overflow() {
    let dir = scratch("hdroverflow");
    let source = format!(
        ".text\n.globl _start\n_start: ret\n.section .text.far,\"ax\",@progbits\nfar: ret\n{}",
        raw_eh_frame(1, "zR", 0x1c, ".quad", &[("_start-.", 1), ("far-.", 1)])
    );
    assemble(&dir, "far", &source);
    std::fs::write(
        dir.join("far.lds"),
        "SECTIONS { . = 0x400000; .text : { *(.text) } .eh_frame_hdr : { *(.eh_frame_hdr) } \
         .eh_frame : { *(.eh_frame) } . = 0x900000000; .far : { *(.text.far) } }\n",
    )
    .unwrap();
    let out = link(&dir, "ld", &["far.o", "-o", "out", "--eh-frame-hdr", "-T", "far.lds"]);
    assert!(!out.status.success(), "GNU ld refuses an .eh_frame_hdr entry beyond sdata4");
}

/// Severity: missing diagnostic.
/// Reference: when GNU ld 2.42/2.44 cannot parse an input `.eh_frame` (an
/// unknown augmentation character, a CIE version other than 1 or 3) it
/// keeps the section as is and warns "error in x.o(.eh_frame); no
/// .eh_frame_hdr table will be created".
/// Repro: a CIE with augmentation "zRX" → GNU: that warning, header with
/// no table; bald GNU mode: the same header, no warning.
/// Offender: `crates/bald-eh-frame/src/lib.rs` `collect_with_policy` (the
/// opaque-section path sets `Table::Omit` without the warning
/// `bald_eh_frame_plan::plan` gives).
#[test]
fn gnu_warns_when_eh_frame_cannot_be_parsed() {
    let dir = scratch("opaque");
    let source = format!(
        ".text\n.globl _start\n_start: ret\nf: ret\n{}",
        raw_eh_frame(1, "zRX", 0x1b, ".long", &[("_start-.", 1), ("f-.", 1)])
    );
    assemble(&dir, "x", &source);
    let out = linked(&dir, "ld", &["x.o", "-o", "out", "--eh-frame-hdr"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("no .eh_frame_hdr table will be created"), "no warning: {stderr}");
}

/// Severity: rejection (valid for the reference).
/// Reference: LLD 23 (`EhReader::getFdeEncoding`) scans the augmentation
/// string only up to 'R' and returns its encoding, so letters after it are
/// never examined: "zRX" links (only "zXR" is "unknown .eh_frame
/// augmentation string").
/// Repro: CIE augmentation "zRX" → LLD 23: links, two-row header; bald
/// ld.lld mode: "unsupported augmentation character 'X'".
/// Offender: `crates/bald-eh-frame-read/src/augmentation.rs` `parse_cie_full`.
#[test]
fn lld_ignores_augmentation_after_r() {
    let dir = scratch("augafter");
    let source = format!(
        ".text\n.globl _start\n_start: ret\nf: ret\n{}",
        raw_eh_frame(1, "zRX", 0x1b, ".long", &[("_start-.", 1), ("f-.", 1)])
    );
    assemble(&dir, "x", &source);
    linked(&dir, "ld.lld", &["x.o", "-o", "out", "--eh-frame-hdr"]);
}

/// Severity: wrong-output (accepts a link GNU ld refuses).
/// Reference: GNU ld 2.42 and 2.44 refuse an absolute 4-byte FDE pc_begin
/// (`R_X86_64_32`, CIE encoding sdata4) in a shared library or PIE:
/// "relocation R_X86_64_32 against symbol `_start' can not be used when
/// making a shared object; recompile with -fPIC". Only word-sized absolute
/// pointers (`R_X86_64_64`) get its PC-relative rewrite.
/// Repro: CIE encoding 0x0b with `.long _start` → GNU: error; bald GNU
/// mode: links, rewriting the CIE to 0x1b.
/// Offender: `crates/bald-eh-frame/src/lib.rs` `parse_records` (`relative`
/// accepts every absolute width, 0/2/3/4/8/10/11/12).
#[test]
fn gnu_refuses_absolute_32bit_fde_pointer_in_shared_object() {
    let dir = scratch("abs32");
    let source = format!(
        ".text\n.globl _start\n_start: ret\nf: ret\n{}",
        raw_eh_frame(1, "zR", 0x0b, ".long", &[("_start", 1), ("f", 1)])
    );
    assemble(&dir, "a", &source);
    let out = link(&dir, "ld", &["a.o", "-shared", "-o", "out.so"]);
    assert!(!out.status.success(), "GNU ld refuses R_X86_64_32 in .eh_frame of a shared object");
}

/// Severity: wrong-output (accepts a link GNU ld refuses; a malformed
/// search table).
/// Reference: GNU ld 2.42 and 2.44 sort the header rows and fail when an
/// FDE starts inside the previous one's range: ".eh_frame_hdr refers to
/// overlapping FDEs", "final link failed: bad value". bald already refuses
/// two FDEs at the same address, but not a partial overlap.
/// Repro: FDEs `[_start, _start+4)` and `[_start+2, _start+6)` → GNU: error;
/// bald GNU mode: links with a two-row table.
/// Offender: `crates/bald-layout-settle/src/unwind.rs` `count` (checks only
/// repeated pc_begin; the range check is in `header.rs`, used only for
/// suspect layouts).
#[test]
fn gnu_refuses_partially_overlapping_fdes() {
    for target in ["_start", "local"] {
        let dir = scratch(target);
        let first = format!("{target}-.");
        let second = format!("{target}+2-.");
        let source = format!(
            ".text\n.globl _start\n_start:\nlocal: .fill 8,1,0x90\n{}",
            raw_eh_frame(1, "zR", 0x1b, ".long", &[(&first, 4), (&second, 4)])
        );
        assemble(&dir, "o", &source);
        let out = link(&dir, "ld", &["o.o", "-o", "out", "--eh-frame-hdr"]);
        assert!(!out.status.success(), "GNU ld refuses overlapping FDEs naming {target}");
    }
}

/// Severity: wrong-output (fold decisions depend on an earlier link).
/// Reference: LLD 23's ICF never folds a section whose FDE has an LSDA
/// (`iterateFDEWithLSDA` gives each its own class); bald's ld.lld mode
/// follows that on a fresh link, while GNU mode folds identical functions
/// with identical exception tables.
/// Repro: `f1`, `f3` identical with identical `.gcc_except_table.*`; link
/// once in GNU mode to `out`, then in ld.lld mode to `out` with the default
/// reuse cache → the ld.lld link reports "removing identical section
/// (.text.f3)"; fresh, it folds nothing. The reverse order loses GNU's fold.
/// Offender: `crates/bald-icf-reuse/src/proof.rs` `key` (the candidate key
/// omits the personality whose rules built the candidate).
#[test]
fn icf_reuse_does_not_carry_folds_across_personalities() {
    let dir = scratch("icfreuse");
    let mut source =
        String::from(".section .text._start,\"ax\",@progbits\n.globl _start\n_start: call f1\ncall f3\nret\n");
    for (name, byte) in [("f1", 1), ("f3", 1)] {
        source += &format!(
            ".section .text.{name},\"ax\",@progbits\n.globl {name}\n.type {name},@function\n{name}:\n\
             .cfi_startproc\n.cfi_personality 0x9b, DW.ref.p\n.cfi_lsda 0x1b, .LA{name}\nret\n.cfi_endproc\n\
             .size {name}, .-{name}\n.section .gcc_except_table.{name},\"a\",@progbits\n.LA{name}: .byte 0xff,0xff,1,{byte}\n"
        );
    }
    source += ".section .text.p,\"ax\",@progbits\np: ret\n.hidden DW.ref.p\n.weak DW.ref.p\n\
               .section .data.rel.local.DW.ref.p,\"awG\",@progbits,DW.ref.p,comdat\nDW.ref.p: .quad p\n";
    assemble(&dir, "l", &source);
    let run = |personality: &str| {
        let out = Command::new(driver(&dir, personality))
            .current_dir(&dir)
            .env_remove("BALD_CACHE")
            .args(["l.o", "-o", "out", "--icf=all", "--print-icf-sections"])
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr)
    };
    assert!(run("ld").contains("removing identical section"), "GNU mode folds f3 into f1");
    let lld = run("ld.lld");
    assert!(!lld.contains("removing identical section"), "ld.lld mode folds an LSDA section after a GNU link: {lld}");
}

/// Severity: wrong-output (low: an extra header and segment).
/// Reference: GNU ld 2.42 and 2.44 build `.eh_frame_hdr` only for the
/// output section named `.eh_frame`; when a script collects the input
/// `.eh_frame` sections into another name (`.myeh : { *(.eh_frame) }`) the
/// `.eh_frame_hdr` statement stays empty and is removed, and no
/// `PT_GNU_EH_FRAME` is written. LLD 23 writes the header regardless.
/// Repro: `SECTIONS { .text : {..} .eh_frame_hdr : { *(.eh_frame_hdr) }
/// .myeh : { *(.eh_frame) } }` with `--eh-frame-hdr` → GNU: no
/// `.eh_frame_hdr`, no `PT_GNU_EH_FRAME`; bald GNU mode: both.
/// Offender: the GNU-mode header decision (bald-layout-unwind /
/// bald-elf-replace-eh) keys on the input sections, not the output name.
#[test]
fn gnu_writes_no_eh_frame_hdr_for_a_renamed_eh_frame() {
    let dir = scratch("renamed");
    assemble(
        &dir,
        "r",
        ".text\n.globl _start\n_start:\n.cfi_startproc\nret\n.cfi_endproc\n\
         f:\n.cfi_startproc\nret\n.cfi_endproc\n",
    );
    std::fs::write(
        dir.join("r.lds"),
        "SECTIONS { . = 0x400000; .text : { *(.text*) } .eh_frame_hdr : { *(.eh_frame_hdr) } \
         .myeh : { *(.eh_frame) } }\n",
    )
    .unwrap();
    linked(&dir, "ld", &["r.o", "-T", "r.lds", "--eh-frame-hdr", "-o", "out"]);
    let out = Command::new("readelf").args(["-S", "-l", "-W"]).arg(dir.join("out")).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(!text.contains(".eh_frame_hdr") && !text.contains("GNU_EH_FRAME"), "{text}");
    // An explicit description that retains the output name still gets a
    // header; merely claiming the input is not the same as renaming it.
    let script = std::fs::read_to_string(dir.join("r.lds")).unwrap().replace(".myeh :", ".eh_frame :");
    std::fs::write(dir.join("r.lds"), script).unwrap();
    linked(&dir, "ld", &["r.o", "-T", "r.lds", "--eh-frame-hdr", "-o", "same"]);
    let out = Command::new("readelf").args(["-S", "-l", "-W"]).arg(dir.join("same")).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains(".eh_frame_hdr") && text.contains("GNU_EH_FRAME"), "{text}");
}

/// Severity: wrong-output (keeps dead code; can fail a link GNU ld completes).
/// Reference: GNU ld 2.42 and 2.44 never keep a code section alive because
/// `.eh_frame` refers to it (`bfd_elf_gc_sections`: "Don't keep code
/// sections referenced by .eh_frame"), whatever the relocation's symbol:
/// an unreferenced global `f` whose FDE's pc_begin names `f` itself (not
/// the section symbol) is collected. LLD 23 collects it too.
/// Repro: `.text.f` with global `f: call missing`, FDE `.long f-.`;
/// `ld --gc-sections` → GNU: links, `f` gone; bald GNU mode: "undefined
/// symbol: missing" (and without the call, `f` is kept).
/// Offender: `crates/bald-gc-unwind/src/lib.rs` `arm_fdes_mode` (GNU mode
/// pushes the target of every FDE naming a global symbol as a GC root).
#[test]
fn gnu_gc_does_not_root_functions_named_by_fdes() {
    let dir = scratch("fderoot");
    let source = format!(
        ".section .text._start,\"ax\",@progbits\n.globl _start\n_start: ret\n\
         .section .text.f,\"ax\",@progbits\n.globl f\nf: call missing\nret\n{}",
        raw_eh_frame(1, "zR", 0x1b, ".long", &[("f-.", 6)])
    );
    assemble(&dir, "g", &source);
    linked(&dir, "ld", &["g.o", "-o", "out", "--gc-sections"]);
}

#[test]
fn gnu_overlap_validation_includes_local_section_symbol_ranges() {
    let dir = scratch("local-overlap");
    let source = format!(
        ".text\n.globl _start\n_start: .fill 8,1,0x90\n{}",
        raw_eh_frame(1, "zR", 0x1b, ".long", &[(".text-.", 4), (".text+2-.", 4)])
    );
    assemble(&dir, "a", &source);
    let out = link(&dir, "ld", &["a.o", "-o", "out", "--eh-frame-hdr"]);
    assert!(!out.status.success(), "GNU also refuses overlapping local-symbol FDE ranges");
    linked(&dir, "ld.lld", &["a.o", "-o", "out.lld", "--eh-frame-hdr"]);
}

#[test]
fn gnu_zero_range_pruning_preserves_riscv_relocation_computed_ranges() {
    let dir = scratch("relocated-range");
    let frames = raw_eh_frame(1, "zR", 0x1b, ".long", &[("_start-.", 0)]).replace("@unwind", "@progbits").replace(
        "\t.long 0\n\t.uleb128 0",
        "\t.long 0\n\t.reloc .-4, R_RISCV_ADD32, .Lend\n\t.reloc .-4, R_RISCV_SUB32, _start\n\t.uleb128 0",
    );
    std::fs::write(dir.join("r.s"), format!(".text\n.globl _start\n_start: ret\n.Lend:\n{frames}")).unwrap();
    let out = Command::new("llvm-mc")
        .args(["-filetype=obj", "-triple", "riscv64-linux-gnu", "r.s", "-o", "r.o"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let relocations = Command::new("readelf").args(["-rW", "r.o"]).current_dir(&dir).output().unwrap();
    assert!(String::from_utf8_lossy(&relocations.stdout).contains("R_RISCV_ADD32"));
    linked(&dir, "ld", &["r.o", "-o", "out", "--eh-frame-hdr"]);
    assert_eq!(fdes(&dir.join("out")).len(), 1, "relocated nonempty range must remain");
}

/// Severity: wrong-output (runtime: unwinding stops early).
/// Reference: LLD 23's ICF folds empty sections too: clang's
/// `-ffunction-sections` body of `void e(void){ __builtin_unreachable(); }`
/// is an empty `.text.e` with a zero-length FDE, and LLD folds every such
/// section into the object's empty `.text`, dropping their FDEs. bald's
/// ld.lld mode never considers a zero-size section, so the zero-length
/// FDEs stay, and LLD's one-row-per-address `.eh_frame_hdr` then points the
/// next function's address at an empty FDE: `_Unwind_Backtrace` from that
/// function returns 2 frames (LLD 23: 7).
/// Repro: empty `.text.e0`/`.text.e1` with FDEs plus `_start`; `ld.lld
/// --icf=all --print-icf-sections` → LLD: "removing identical section
/// (.text.e0)" and "(.text.e1)"; bald: neither.
/// Offender: `crates/bald-icf-candidates/src/lib.rs` `collect_candidates`
/// (`s.sh_size == 0` skips the section before the candidate checks).
#[test]
fn lld_icf_folds_empty_function_sections() {
    let dir = scratch("icfempty");
    assemble(
        &dir,
        "e",
        ".text\n.section .text._start,\"ax\",@progbits\n.globl _start\n_start:\n.cfi_startproc\nret\n.cfi_endproc\n\
         .section .text.e0,\"ax\",@progbits\n.globl e0\ne0:\n.cfi_startproc\n.cfi_endproc\n\
         .section .text.e1,\"ax\",@progbits\n.globl e1\ne1:\n.cfi_startproc\n.cfi_endproc\n",
    );
    let out = linked(&dir, "ld.lld", &["e.o", "-o", "out", "--icf=all", "--print-icf-sections"]);
    let report = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    assert!(report.contains("(.text.e1)"), "empty sections are not folded: {report:?}");
}
