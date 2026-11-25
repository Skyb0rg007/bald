#![cfg(target_os = "linux")]
use bald_test_support_base::bald_as;
use bald_test_support_base::elf_core::TestDir;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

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

fn link(dir: &Path, personality: &str, args: &[&str]) -> Output {
    Command::new(bald_as(dir, personality)).current_dir(dir).env("BALD_CACHE", "0").args(args).output().unwrap()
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

/// GNU ld 2.42 and 2.44 remove an FDE whose address range is zero (`f:
/// .cfi_startproc` / `.cfi_endproc` with no code) from the output `.eh_frame`;
/// only the non-empty FDEs remain.
#[test]
fn gnu_drops_zero_length_fdes() {
    let tmp = TestDir::new();
    let dir = tmp.dir.path().to_path_buf();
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

/// GNU ld 2.42 and 2.44 build `.eh_frame_hdr`'s table only as datarel|sdata4;
/// an FDE whose pc_begin is more than 2 GiB from the header fails the link
/// (".eh_frame_hdr entry overflow", "final link failed: bad value").
#[test]
fn gnu_refuses_eh_frame_hdr_entry_overflow() {
    let tmp = TestDir::new();
    let dir = tmp.dir.path().to_path_buf();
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

/// When GNU ld 2.42/2.44 cannot parse an input `.eh_frame` (an unknown
/// augmentation character, a CIE version other than 1 or 3) it keeps the
/// section as is and warns "error in x.o(.eh_frame); no .eh_frame_hdr table
/// will be created".
#[test]
fn gnu_warns_when_eh_frame_cannot_be_parsed() {
    let tmp = TestDir::new();
    let dir = tmp.dir.path().to_path_buf();
    let source = format!(
        ".text\n.globl _start\n_start: ret\nf: ret\n{}",
        raw_eh_frame(1, "zRX", 0x1b, ".long", &[("_start-.", 1), ("f-.", 1)])
    );
    assemble(&dir, "x", &source);
    let out = linked(&dir, "ld", &["x.o", "-o", "out", "--eh-frame-hdr"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("no .eh_frame_hdr table will be created"), "no warning: {stderr}");
}

/// LLD 23 (`EhReader::getFdeEncoding`) scans the augmentation string only up to
/// 'R' and returns its encoding, so letters after it are never examined: "zRX"
/// links (only "zXR" is "unknown .eh_frame augmentation string").
#[test]
fn lld_ignores_augmentation_after_r() {
    let tmp = TestDir::new();
    let dir = tmp.dir.path().to_path_buf();
    let source = format!(
        ".text\n.globl _start\n_start: ret\nf: ret\n{}",
        raw_eh_frame(1, "zRX", 0x1b, ".long", &[("_start-.", 1), ("f-.", 1)])
    );
    assemble(&dir, "x", &source);
    linked(&dir, "ld.lld", &["x.o", "-o", "out", "--eh-frame-hdr"]);
}

/// GNU ld 2.42 and 2.44 refuse an absolute 4-byte FDE pc_begin (`R_X86_64_32`,
/// CIE encoding sdata4) in a shared library or PIE: "relocation R_X86_64_32
/// against symbol `_start' can not be used when making a shared object;
/// recompile with -fPIC". Only word-sized absolute pointers (`R_X86_64_64`) get
/// its PC-relative rewrite.
#[test]
fn gnu_refuses_absolute_32bit_fde_pointer_in_shared_object() {
    let tmp = TestDir::new();
    let dir = tmp.dir.path().to_path_buf();
    let source = format!(
        ".text\n.globl _start\n_start: ret\nf: ret\n{}",
        raw_eh_frame(1, "zR", 0x0b, ".long", &[("_start", 1), ("f", 1)])
    );
    assemble(&dir, "a", &source);
    let out = link(&dir, "ld", &["a.o", "-shared", "-o", "out.so"]);
    assert!(!out.status.success(), "GNU ld refuses R_X86_64_32 in .eh_frame of a shared object");
}

/// GNU ld 2.42 and 2.44 sort the header rows and fail when an FDE starts inside
/// the previous one's range: ".eh_frame_hdr refers to overlapping FDEs", "final
/// link failed: bad value".
#[test]
fn gnu_refuses_partially_overlapping_fdes() {
    for target in ["_start", "local"] {
        let tmp = TestDir::new();
        let dir = tmp.dir.path().to_path_buf();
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

#[test]
fn icf_reuse_does_not_carry_folds_across_personalities() {
    let tmp = TestDir::new();
    let dir = tmp.dir.path().to_path_buf();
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
        let out = Command::new(bald_as(&dir, personality))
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

/// GNU ld 2.42 and 2.44 build `.eh_frame_hdr` only for the output section named
/// `.eh_frame`; when a script collects the input `.eh_frame` sections into
/// another name (`.myeh : { *(.eh_frame) }`) the `.eh_frame_hdr` statement
/// stays empty and is removed, and no `PT_GNU_EH_FRAME` is written. LLD 23
/// writes the header regardless.
#[test]
fn gnu_writes_no_eh_frame_hdr_for_a_renamed_eh_frame() {
    let tmp = TestDir::new();
    let dir = tmp.dir.path().to_path_buf();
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

/// GNU ld 2.42 and 2.44 never keep a code section alive because `.eh_frame`
/// refers to it (`bfd_elf_gc_sections`: "Don't keep code sections referenced by
/// .eh_frame"), whatever the relocation's symbol: an unreferenced global `f`
/// whose FDE's pc_begin names `f` itself (not the section symbol) is collected.
/// LLD 23 collects it too.
#[test]
fn gnu_gc_does_not_root_functions_named_by_fdes() {
    let tmp = TestDir::new();
    let dir = tmp.dir.path().to_path_buf();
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
    let tmp = TestDir::new();
    let dir = tmp.dir.path().to_path_buf();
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
    let tmp = TestDir::new();
    let dir = tmp.dir.path().to_path_buf();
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

/// LLD 23's ICF folds empty sections too: clang's `-ffunction-sections` body of
/// `void e(void){ __builtin_unreachable(); }` is an empty `.text.e` with a
/// zero-length FDE, and LLD folds every such section into the object's empty
/// `.text`, dropping their FDEs.
#[test]
fn lld_icf_folds_empty_function_sections() {
    let tmp = TestDir::new();
    let dir = tmp.dir.path().to_path_buf();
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
