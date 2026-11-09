#![cfg(target_os = "linux")]
//! Round-34 audit of RISC-V and LoongArch linker relaxation (RELAX), against
//! GNU ld 2.44 and LLD 23 on small `llvm-mc` inputs.

use bald_test_support_base::bald_executable;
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

/// Severity: wrong-decision (valid link refused).
/// Reference: GNU ld 2.44 and LLD 23 measure `R_RISCV_ALIGN` /
/// `R_LARCH_ALIGN` padding on the address the aligned instruction finally
/// gets, so an input section placed under a script's `SUBALIGN(n)` (which
/// lowers its alignment below what its padding asks) still comes out
/// aligned: both put `g` at 0x10010 below.
/// Repro: `.text : SUBALIGN(2) { *(.text.a) *(.text.b) }`, `.text.a` holds
/// a relaxable `call f` (riscv64) / `la.local` (loongarch64) and `.text.b`
/// a `.p2align 4` before `g`; bald refuses with "R_RISCV_ALIGN at 0x2 does
/// not align after relaxation: its section is less aligned than the padding
/// asks" (and the `R_LARCH_ALIGN` twin), in both personalities.
/// Offender: `bald-layout-relax/src/lib.rs` `Section::plan` and
/// `bald-layout-relax-loongarch64/src/lib.rs` `plan_section` (the ALIGN arm
/// keeps `(-(base + off - deleted)) & (align - 1)` bytes, assuming the
/// section keeps its unrelaxed address modulo the padding's alignment —
/// the premise `bald-layout-relax-drift` states and SUBALIGN breaks).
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
                if g % 16 != 0 {
                    failures.push(format!("{out}: g at {g:#x} is not 16-byte aligned"));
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

/// Severity: wrong-output (low: an initial-exec GOT slot and load LLD does
/// not emit).
/// Reference: LLD 23 rewrites a loongarch32 executable's initial-exec
/// `pcalau12i`+`ld.w` pair against a thread-local it defines to local-exec
/// (`nop; ori $a0, $zero, 16`), with or without `--no-relax`, and emits no
/// `.got` — exactly as it rewrites loongarch64's `ld.d` form.
/// Repro: `la.tls.ie $a0, t1` (llvm-mc `-triple loongarch32 -mattr=+relax`),
/// `t1` at TLS offset 16; `ld.lld t.o` → bald keeps `pcalau12i $a0, ...;
/// ld.w $a0, ...` from a TP-offset GOT slot (its loongarch64 twin is
/// rewritten).
/// Offender: `bald-reloc-scan-loongarch64/src/lib.rs` `tls_ie_low_index`
/// (accepts only an `ld.d` low part, so the LA32 `ld.w` pair never takes the
/// IE→LE arm in `bald-output-apply-loongarch64`).
#[test]
fn a34_relax_04_lld_loongarch32_ie_becomes_le() {
    let dir = scratch("la32-ie-le");
    assemble(
        &dir,
        "loongarch32",
        "+relax",
        "t",
        ".text\n.globl _start\n_start:\n la.tls.ie $a0, t1\n ret\n\
         .section .tbss,\"awT\",@nobits\n.space 16\nt1: .space 4\n",
    );
    linked(&dir, "ld.lld", &["t.o", "-o", "t"]);
    let text = disassemble(&dir.join("t"));
    assert!(
        !text.contains("pcalau12i") && !text.contains("ld.w") && text.contains("ori"),
        "initial-exec GOT load kept:\n{text}"
    );
}
