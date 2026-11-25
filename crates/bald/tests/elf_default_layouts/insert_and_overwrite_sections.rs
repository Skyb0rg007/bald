#![cfg(target_os = "linux")]
use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::Command;

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit34-insertrun2-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A directory holding `ld` (GNU personality) and `ld.lld` symlinks to bald.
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

/// Assembles x86-64 `source` with the host `as`.
fn assemble(dir: &Path, name: &str, source: &str) -> PathBuf {
    let src = dir.join(format!("{name}.s"));
    std::fs::write(&src, source).unwrap();
    let obj = dir.join(format!("{name}.o"));
    let out = Command::new("as").arg(&src).arg("-o").arg(&obj).output().unwrap();
    assert!(out.status.success(), "as: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

/// Links with bald run under the personality `name` (`ld` or `ld.lld`).
fn link(dir: &Path, name: &str, args: &[&str]) -> Result<PathBuf, String> {
    let exe = dir.join(format!("{name}-{}.out", args.len()));
    let out = Command::new(bald_bin(dir).join(name))
        .current_dir(dir)
        .env("BALD_CACHE", "0")
        .args(args)
        .arg("-o")
        .arg(&exe)
        .output()
        .unwrap();
    if out.status.success() { Ok(exe) } else { Err(String::from_utf8_lossy(&out.stderr).into_owned()) }
}

fn exit_code(exe: &Path) -> Option<i32> {
    Command::new(exe).output().unwrap().status.code()
}

/// In LLD an output section's alignment is the maximum of
/// its `ALIGN(n)` and its input sections' alignments, so a script symbol
/// assigned at the start of the section body is the address of the first
/// (16-aligned) input section. LLD 23.1.1 links `.snb ALIGN(8) : { nb_s = .;
/// KEEP(*(.nb0)) nb_e = .; }` (`INSERT AFTER .data`, `.data` ending at 8 mod
/// 16, `.nb0` 32 bytes aligned to 16) with `.snb` 16-aligned, and the
/// program exits with `nb_e - nb_s` = 32.
#[test]
fn a34_insertrun2_01_lld_insert_header_align_below_input_alignment_keeps_symbols_on_input() {
    if !have("as") {
        eprintln!("skipping: as not found");
        return;
    }
    let dir = scratch("01");
    let obj = assemble(
        &dir,
        "nb",
        ".globl _start\n_start:\n  lea nb_e(%rip), %rax\n  lea nb_s(%rip), %rdi\n  sub %rdi, %rax\n  mov %eax, %edi\n  mov $60, %eax\n  syscall\n\
         .section .nb0,\"aw\",@nobits\n.p2align 4\n.globl nb0_b\nnb0_b: .zero 32\n.data\n.quad 1\n",
    );
    for address in ["ALIGN(8)", ".", ". + 0", "ALIGN(., 8)", "0x203008"] {
        std::fs::write(
            dir.join("ins.ld"),
            format!("SECTIONS {{ .snb {address} : {{ nb_s = .; KEEP(*(.nb0)) nb_e = .; }} }} INSERT AFTER .data;\n"),
        )
        .unwrap();
        let exe = link(&dir, "ld.lld", &["-static", obj.to_str().unwrap(), "-T", "ins.ld"]).unwrap();
        assert_eq!(exit_code(&exe), Some(32), "{address}: nb_e - nb_s must be the 32 bytes of .nb0 (LLD 23 exits 32)");
    }
    // A replacing script still honors a deliberately unaligned address,
    // including when it contains an INSERT fragment.
    let full = "ENTRY(_start)\nPHDRS { text PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); }\n\
                SECTIONS { . = 0x200000 + SIZEOF_HEADERS; .text : { *(.text) } :text\n\
                . = ALIGN(4096); .data : { *(.data) } :data }\n\
                SECTIONS { .snb 0x203008 : { nb_s = .; KEEP(*(.nb0)) nb_e = .; } :data } INSERT AFTER .data;\n";
    std::fs::write(dir.join("full.ld"), full).unwrap();
    let exe = link(&dir, "ld.lld", &["-static", obj.to_str().unwrap(), "-T", "full.ld"]).unwrap();
    assert_eq!(exit_code(&exe), Some(40), "full script keeps its explicit unaligned section address (LLD 23 exits 40)");
}

/// LLD's `OVERWRITE_SECTIONS` description replaces the
/// built-in description of its name and is laid out where that section would
/// go; an `ALIGN(n)` on it (or a leading `. = ALIGN(n)` in its body) moves
/// it and everything after it. LLD 23.1.1 links
/// `OVERWRITE_SECTIONS { .rodata ALIGN(64) : { *(.rodata) } }` with the
/// assembler program below (`-static` and `-pie --no-dynamic-linker`) and
/// both programs exit 42 (12 from `.data` + 30 from `.rodata`).
#[test]
fn a34_insertrun2_02_lld_overwrite_sections_header_align_moves_following_sections() {
    if !have("as") {
        return;
    }
    let dir = scratch("02");
    let obj = assemble(
        &dir,
        "ow",
        ".globl _start\n_start:\n  mov val(%rip), %edi\n  add tab(%rip), %edi\n  mov $60, %eax\n  syscall\n\
         .section .rodata,\"a\"\n.p2align 2\ntab: .long 30\n\
         .section .eh_frame,\"a\",@progbits\n.p2align 3\n.quad 0\n\
         .data\n.p2align 2\nval: .long 12\n",
    );
    let o = obj.to_str().unwrap();
    for description in [
        ".rodata ALIGN(64) : { *(.rodata) }",
        ".rodata : { . = ALIGN(64); *(.rodata) }",
        ".myro : { . = ALIGN(32); *(.rodata) }",
    ] {
        std::fs::write(dir.join("ow.ld"), format!("OVERWRITE_SECTIONS {{ {description} }}\n")).unwrap();
        let pie = link(&dir, "ld.lld", &["-pie", "--no-dynamic-linker", o, "-T", "ow.ld"]).unwrap();
        assert_eq!(exit_code(&pie), Some(42), "static-PIE {description}: LLD 23 exits 42");
        let stat = link(&dir, "ld.lld", &["-static", o, "-T", "ow.ld"]).expect("LLD 23 links the -static program");
        assert_eq!(exit_code(&stat), Some(42), "static {description}: LLD 23 exits 42");
    }
}

/// LLD accepts `OVERWRITE_SECTIONS` together with `INSERT`
/// fragments (each overwrite description replaces the built-in description
/// of its name; the fragments are inserted into the resulting layout).
/// LLD 23.1.1 links `OVERWRITE_SECTIONS { .data : { ds_ = .; *(.data) de_ = .; } }`
/// plus `SECTIONS { .ins : { is_ = .; KEEP(*(.ins.*)) } } INSERT AFTER .text;`
/// (one script file, or one `-T` each, in either order) with the assembler
/// program below, `-static` and `-pie --no-dynamic-linker`, and the program
/// exits 46 (`de_ - ds_` = 16 plus the 30 at `is_`); glibc C programs
/// (PIE, static) on x86-64, AArch64 and i386 run too.
#[test]
fn a34_insertrun2_03_lld_overwrite_sections_with_insert_fragment_links() {
    if !have("as") {
        return;
    }
    let dir = scratch("03");
    let obj = assemble(
        &dir,
        "q",
        ".globl _start\n_start:\n  lea de_(%rip), %rax\n  lea ds_(%rip), %rdi\n  sub %rdi, %rax\n  add is_(%rip), %eax\n  mov %eax, %edi\n  mov $60, %eax\n  syscall\n\
         .section .ins.0,\"a\"\n.p2align 2\n.long 30\n.data\n.p2align 3\n.quad 1, 2\n",
    );
    std::fs::write(
        dir.join("q.ld"),
        "OVERWRITE_SECTIONS { .data : { ds_ = .; *(.data) de_ = .; } }\nSECTIONS { .ins : { is_ = .; KEEP(*(.ins.*)) } } INSERT AFTER .text;\n",
    )
    .unwrap();
    let overwrite = "OVERWRITE_SECTIONS { .data : { ds_ = .; *(.data) de_ = .; } }\n";
    let insert = "SECTIONS { .ins : { is_ = .; KEEP(*(.ins.*)) } } INSERT AFTER .text;\n";
    std::fs::write(dir.join("overwrite.ld"), overwrite).unwrap();
    std::fs::write(dir.join("insert.ld"), insert).unwrap();
    std::fs::write(dir.join("reverse.ld"), format!("{insert}{overwrite}")).unwrap();
    let o = obj.to_str().unwrap();
    for scripts in [
        &["-T", "q.ld"][..],
        &["-T", "reverse.ld"][..],
        &["-T", "overwrite.ld", "-T", "insert.ld"][..],
        &["-T", "insert.ld", "-T", "overwrite.ld"][..],
    ] {
        for mode in [&["-static"][..], &["-pie", "--no-dynamic-linker"][..]] {
            let args: Vec<&str> = mode.iter().copied().chain([o]).chain(scripts.iter().copied()).collect();
            let exe = link(&dir, "ld.lld", &args).expect("LLD 23 links OVERWRITE_SECTIONS with an INSERT fragment");
            assert_eq!(exit_code(&exe), Some(46), "{mode:?} {scripts:?}: LLD 23 exits 46");
        }
    }
    std::fs::write(
        dir.join("full.ld"),
        "SECTIONS { . = 0x400000 + SIZEOF_HEADERS; .text : { *(.text) } .data : { *(.data) } }\n\
         OVERWRITE_SECTIONS { .data ALIGN(4096) : { ds_ = .; *(.data) de_ = .; } }\n\
         SECTIONS { .ins ALIGN(4096) : { is_ = .; KEEP(*(.ins.*)) } } INSERT AFTER .text;\n",
    )
    .unwrap();
    let full = link(&dir, "ld.lld", &["-static", o, "-T", "full.ld"]).unwrap();
    assert_eq!(exit_code(&full), Some(46), "full SECTIONS plus overwrite and INSERT: LLD 23 exits 46");
}

/// Assembles `source` for `triple` with LLVM MC.
fn llvm_mc(dir: &Path, triple: &str, name: &str, source: &str) -> PathBuf {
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

/// GNU ld 2.44's lazy-binding sparc64 scripts (`elf64_sparc`,
/// non-PIE, PIE, static and shared) end the RELRO region
/// (`. = DATA_SEGMENT_RELRO_END (0, .);`) *before* `.got`, and its `-z now`
/// scripts end it after `.got` but before `.plt`, `.iplt` and `.data`, so a
/// section `INSERT`ed after `.got` (lazy) or before `.data` (`-z now`) stays
/// writable: for `SECTIONS { .w : { KEEP(*(.wtab)) } } INSERT AFTER .got;`
/// GNU's PT_GNU_RELRO ends at `.got` (at `.w` with `-z now` and
/// `INSERT BEFORE .data`) and glibc 2.39 programs (static, PIE, non-PIE) that
/// store into `.w` print `5 13` under qemu-sparc64.
#[test]
fn a34_insertrun2_04_gnu_sparc64_insert_after_got_stays_writable() {
    if !have("llvm-mc") || !have("readelf") {
        return;
    }
    let dir = scratch("04");
    let obj = llvm_mc(
        &dir,
        "sparc64-linux-gnu",
        "s",
        ".globl _start\n.text\n_start:\n  sethi %hi(_GLOBAL_OFFSET_TABLE_-4), %l7\n  rd %pc, %o7\n\
         add %l7, %lo(_GLOBAL_OFFSET_TABLE_+4), %l7\n  add %l7, %o7, %l7\n  sethi %gdop_hix22(wtab), %o0\n\
         xor %o0, %gdop_lox10(wtab), %o0\n  ldx [%l7 + %o0], %o0, %gdop(wtab)\n  mov 1, %g1\n  ta 0x6d\n\
         .section .data.rel.ro,\"aw\"\n.xword 1\n.section .wtab,\"aw\"\n.globl wtab\nwtab: .xword 1, 2, 3, 4\n\
         .data\n.xword 5\n",
    );
    std::fs::write(dir.join("w.ld"), "SECTIONS { .w : { KEEP(*(.wtab)) } } INSERT AFTER .got;\n").unwrap();
    std::fs::write(dir.join("now.ld"), "SECTIONS { .w : { KEEP(*(.wtab)) } } INSERT BEFORE .data;\n").unwrap();
    let o = obj.to_str().unwrap();
    let cases: [&[&str]; 4] = [
        &["-static", "-T", "w.ld"],
        &["-T", "w.ld"],
        &["-static", "-z", "now", "-T", "now.ld"],
        &["-z", "now", "-T", "now.ld"],
    ];
    let mut bad = Vec::new();
    for mode in cases {
        let args: Vec<&str> = [o].into_iter().chain(mode.iter().copied()).collect();
        let image = link(&dir, "ld", &args).unwrap();
        let readelf = |flag: &str| {
            let out = Command::new("readelf").arg(flag).arg(&image).output().unwrap();
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        let hex = |s: &str| u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap();
        let segments = readelf("-lW");
        let relro: Vec<_> = segments
            .lines()
            .find(|l| l.trim_start().starts_with("GNU_RELRO"))
            .expect("PT_GNU_RELRO")
            .split_whitespace()
            .map(str::to_owned)
            .collect();
        let (start, end) = (hex(&relro[2]), hex(&relro[2]) + hex(&relro[5]));
        let sections = readelf("-SW");
        let w = sections
            .lines()
            .find_map(|l| {
                let f: Vec<_> = l.split_whitespace().collect();
                let at = f.iter().position(|x| *x == ".w")?;
                Some(hex(f[at + 2]))
            })
            .expect(".w");
        let (lo, hi) = (start & !0x1fff, end & !0x1fff);
        if (lo..hi).contains(&w) {
            bad.push(format!(
                "{mode:?}: .w at {w:#x} is inside the protected RELRO pages [{lo:#x}, {hi:#x}) (PT_GNU_RELRO {start:#x}..{end:#x})"
            ));
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}
