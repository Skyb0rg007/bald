#![cfg(target_os = "linux")]
//! Round-34 audit of RISC-V and LoongArch linker relaxation (RELAX), against
//! GNU ld 2.44 and LLD 23 on small `llvm-mc` inputs.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_tools::{read_at_va, readelf_stdout};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit34-relax-{name}-{}", std::process::id()));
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

fn assemble(dir: &Path, triple: &str, attrs: &str, name: &str, source: &str) -> PathBuf {
    let src = dir.join(format!("{name}.s"));
    std::fs::write(&src, source).unwrap();
    let obj = dir.join(format!("{name}.o"));
    let out = Command::new("llvm-mc")
        .args(["-filetype=obj", "-triple", triple, &format!("-mattr={attrs}")])
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .output()
        .unwrap();
    assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

fn link(dir: &Path, personality: &str, args: &[&str]) -> Output {
    Command::new(driver(dir, personality)).current_dir(dir).env("BALD_CACHE", "0").args(args).output().unwrap()
}

fn linked(dir: &Path, personality: &str, args: &[&str]) {
    let out = link(dir, personality, args);
    assert!(out.status.success(), "bald as {personality} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

/// `name`'s value in `image`'s symbol table.
fn symbol(image: &Path, name: &str) -> u64 {
    let out = Command::new("llvm-nm").arg(image).output().unwrap();
    assert!(out.status.success(), "llvm-nm: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .find_map(|line| {
            let mut fields = line.split_whitespace();
            let value = fields.next()?;
            let _kind = fields.next()?;
            (fields.next()? == name).then(|| u64::from_str_radix(value, 16).unwrap())
        })
        .unwrap_or_else(|| panic!("{name} not in {}", image.display()))
}

/// SUBALIGN lowers each input's placement alignment, but ALIGN relocations
/// still trim padding to align `g`'s absolute address. GNU ld 2.44 and LLD 23
/// place `g` at 0x10010 in both modes; relaxing the preceding section moves
/// `f` earlier and leaves more padding between it and `g`.
#[test]
fn a34_relax_01_align_padding_under_subalign() {
    let dir = scratch("subalign");
    assemble(
        &dir,
        "riscv64",
        "+c,+relax",
        "rv",
        ".section .text.a,\"ax\",@progbits\n.globl _start\n_start:\n call f\n ret\n\
         .section .text.b,\"ax\",@progbits\nf:\n nop\n .p2align 4\n.globl g\ng: ret\n",
    );
    assemble(
        &dir,
        "loongarch64",
        "+relax",
        "la",
        ".section .text.a,\"ax\",@progbits\n.globl _start\n_start:\n la.local $a0, g\n ret\n\
         .section .text.b,\"ax\",@progbits\nf:\n nop\n .p2align 4\n.globl g\ng: ret\n",
    );
    std::fs::write(dir.join("rv.ld"), "SECTIONS { . = 0x10000; .text : SUBALIGN(2) { *(.text.a) *(.text.b) } }\n")
        .unwrap();
    std::fs::write(dir.join("la.ld"), "SECTIONS { . = 0x10000; .text : SUBALIGN(4) { *(.text.a) *(.text.b) } }\n")
        .unwrap();
    let mut failures = Vec::new();
    for arch in ["rv", "la"] {
        for personality in ["ld", "ld.lld"] {
            for no_relax in [false, true] {
                let out = format!("{arch}-{personality}-{no_relax}");
                let mut args =
                    vec!["-T".to_owned(), format!("{arch}.ld"), format!("{arch}.o"), "-o".to_owned(), out.clone()];
                if no_relax {
                    args.push("--no-relax".to_owned());
                }
                let result = link(&dir, personality, &args.iter().map(String::as_str).collect::<Vec<_>>());
                if !result.status.success() {
                    failures.push(format!("{out}: {}", String::from_utf8_lossy(&result.stderr).trim()));
                    continue;
                }
                let g = symbol(&dir.join(&out), "g");
                let f = symbol(&dir.join(&out), "f");
                let expected_f = match (arch, no_relax) {
                    ("rv", false) => 0x10006,
                    ("rv", true) => 0x1000a,
                    ("la", false) => 0x10008,
                    ("la", true) => 0x1000c,
                    _ => unreachable!(),
                };
                if (f, g) != (expected_f, 0x10010) {
                    failures.push(format!("{out}: (f, g) = ({f:#x}, {g:#x}), expected ({expected_f:#x}, 0x10010)"));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

fn disassemble(image: &Path) -> String {
    let out = Command::new("llvm-objdump").args(["-d", "--no-show-raw-insn"]).arg(image).output().unwrap();
    assert!(out.status.success(), "llvm-objdump: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

/// Severity: wrong-output (low: an initial-exec GOT slot and load GNU ld
/// does not emit).
/// Reference: GNU ld 2.44 (LoongArch) rewrites an executable's
/// `pcalau12i`+`ld.d` initial-exec pair that carries `R_LARCH_RELAX`
/// markers, against a thread-local the executable defines, to local-exec:
/// `li.w $a0, 0x10` with relaxation, `lu12i.w`+`ori` under `--no-relax`,
/// and the image has no `.got` (non-PIE and PIE alike).
/// Repro: `.reloc`-marked `R_LARCH_TLS_IE_PC_HI20`/`_LO12` + `R_LARCH_RELAX`
/// on `pcalau12i $a0, 0; ld.d $a0, $a0, 0` against `t2` at TLS offset 0x10;
/// `ld t.o` → bald keeps `pcalau12i; ld.d` from a TP-offset GOT slot. (The
/// ld.lld personality already rewrites it, A34-LLDOPTS-16.)
/// Offender: `bald-output-apply-loongarch64/src/lib.rs` (the
/// `R_LARCH_TLS_IE_PC_HI20` rewrite arm requires `layout.lld`) and the GOT
/// scan that allocates the TP-offset slot in GNU mode.
#[test]
fn a34_relax_02_gnu_loongarch_relaxable_ie_becomes_le() {
    let dir = scratch("la-ie-le");
    assemble(
        &dir,
        "loongarch64",
        "+relax",
        "t",
        ".text\n.globl _start\n_start:\n\
         .reloc ., R_LARCH_TLS_IE_PC_HI20, t2\n.reloc ., R_LARCH_RELAX\n pcalau12i $a0, 0\n\
         .reloc ., R_LARCH_TLS_IE_PC_LO12, t2\n.reloc ., R_LARCH_RELAX\n ld.d $a0, $a0, 0\n ret\n\
         .section .tbss,\"awT\",@nobits\n.space 0x10\nt2: .space 0x10\n",
    );
    let mut failures = Vec::new();
    for (options, out) in [(&[][..], "relax"), (&["--no-relax"][..], "norelax"), (&["-pie"][..], "pie")] {
        let mut args = options.to_vec();
        args.extend(["t.o", "-o", out]);
        linked(&dir, "ld", &args);
        let text = disassemble(&dir.join(out));
        if text.contains("pcalau12i") || text.contains("ld.d") {
            failures.push(format!("{out}: initial-exec GOT load kept:\n{text}"));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// Severity: wrong-decision (valid link refused).
/// Reference: GNU ld 2.44's default riscv64 script sets
/// `__global_pointer$ = MIN(__SDATA_BEGIN__ + 0x800, MAX(__DATA_BEGIN__ +
/// 0x800, __BSS_END__ - 0x800))`; when the data is about 4 KiB that is
/// `__BSS_END__ - 0x800`, which does not move with `.data` when shrinking
/// text slides `.data` down under a 64-byte-aligned `.bss`. GNU ld links
/// the input below (it keeps `x`'s `lui`/`lw`, which it would otherwise
/// move onto gp).
/// Repro: a `tail g` (which relaxes to `c.j`), `lui`/`lw` of `x` at
/// `.data`+8, a 4-byte `.sdata`, and a `.p2align 6` `.bss` of 4048 bytes;
/// `ld t.o` → bald plans `x` gp-relative on the unrelaxed layout (gp - 0x7f8)
/// and then refuses: "riscv relocation 27 against `x` is out of gp range
/// after relaxation".
/// The same refusal follows a script `__global_pointer$ = . + 0x800;` in
/// the gap between `.data` and a more aligned `.sdata` (GNU ld links it).
/// Offender: `bald-layout-relax/src/lib.rs` `GpWindow::new`: the section
/// holding `gp - 0x800` gets margin 0 ("only the anchor itself follows gp
/// wherever it is put"), but gp follows `__BSS_END__`, not that section.
#[test]
fn a34_relax_03_gp_window_when_gp_follows_bss_end() {
    let dir = scratch("gp-bss-end");
    assemble(
        &dir,
        "riscv64",
        "+c,+relax",
        "t",
        ".globl _start\n_start:\n tail g\n lui a0, %hi(x)\n lw a0, %lo(x)(a0)\n\
         lui a1, %hi(y)\n lw a1, %lo(y)(a1)\ng: ret\n\
         .data\n.p2align 3\nw: .quad 0\nx: .quad 0\n\
         .section .sdata,\"aw\"\ny: .word 1\n.bss\n.p2align 6\nz: .space 4048\n",
    );
    linked(&dir, "ld", &["t.o", "-o", "t"]);
    // The same assumption with a script that sets gp in the gap after
    // `.data`: gp follows `.data`'s end, `.sdata` (16-aligned) does not.
    assemble(
        &dir,
        "riscv64",
        "+c,+relax",
        "s",
        ".globl _start\n_start:\n tail g\n lui a0, %hi(y)\n lw a0, %lo(y)(a0)\ng: ret\n\
         .data\n.p2align 2\nw: .space 12\n.section .sdata,\"aw\"\n.p2align 4\nq: .space 4088\ny: .word 0\n",
    );
    std::fs::write(
        dir.join("s.ld"),
        "SECTIONS { . = 0x10000; .text : { *(.text) } .data : { *(.data) } \
         __global_pointer$ = . + 0x800; .sdata : { *(.sdata) } }\n",
    )
    .unwrap();
    linked(&dir, "ld", &["-T", "s.ld", "s.o", "-o", "s"]);
}

/// LLD rewrites the legacy LA32 PCALA initial-exec pair to a local-exec
/// constant. Spell its relocations explicitly: LLVM 22's `la.tls.ie` pseudo
/// now emits PCADD relocations, which LLD 23 also leaves as a GOT load.
#[test]
fn a34_relax_04_lld_loongarch32_ie_becomes_le() {
    let dir = scratch("la32-ie-le");
    assemble(
        &dir,
        "loongarch32",
        "+relax",
        "t",
        ".text\n.globl _start\n_start:\n\
         .reloc ., R_LARCH_TLS_IE_PC_HI20, t1\n.reloc ., R_LARCH_RELAX\n pcalau12i $a0, 0\n\
         .reloc ., R_LARCH_TLS_IE_PC_LO12, t1\n.reloc ., R_LARCH_RELAX\n ld.w $a0, $a0, 0\n ret\n\
         .section .tbss,\"awT\",@nobits\n.space 16\nt1: .space 4\n",
    );
    for flags in [&[][..], &["--no-relax"][..], &["-pie"][..]] {
        let args = [&["t.o", "-o", "t"][..], flags].concat();
        linked(&dir, "ld.lld", &args);
        let image = dir.join("t");
        let text = disassemble(&image);
        assert!(
            !text.contains("pcalau12i") && !text.contains("ld.w") && text.contains("ori"),
            "{flags:?}: initial-exec GOT load kept:\n{text}"
        );
        // ori $a0, $zero, 16 must materialize this thread-local's TP offset.
        let code = read_at_va(&image, symbol(&image, "_start"), 8);
        assert!(code.chunks_exact(4).any(|word| word == [0x04, 0x40, 0x80, 0x03]), "{text}");
        let sections = readelf_stdout(&["-SW"], &image);
        assert!(!sections.lines().any(|line| line.split_whitespace().any(|column| column == ".got")), "{sections}");
    }
}
