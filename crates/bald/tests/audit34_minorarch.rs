#![cfg(target_os = "linux")]
//! Audit 34, MINORARCH: LoongArch64 (outside relaxation), m68k and SH-4 ELF
//! links in both personalities. References: GNU ld 2.44 (Ubuntu
//! `binutils-{loongarch64,m68k,sh4}-linux-gnu` cross builds) and, where it
//! has the target, LLD 23.1.1 (LoongArch only; LLD has no m68k or SuperH
//! port). Inputs are assembled with LLVM MC, which has LoongArch and m68k
//! (not SuperH) assemblers.

use bald_test_support_base::bald_executable;
use std::path::PathBuf;
use std::process::{Command, Output};

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

fn tools() -> bool {
    have("llvm-mc") && have("llvm-readelf")
}

struct Case {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
}

impl Case {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        for name in ["ld", "ld.lld"] {
            std::os::unix::fs::symlink(bald_executable(), dir.join(name)).unwrap();
        }
        Self { _tmp: tmp, dir }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// Assemble `source` for `triple` with LLVM MC into `name`.o.
    fn asm(&self, triple: &str, name: &str, source: &str) -> String {
        std::fs::write(self.path(&format!("{name}.s")), source).unwrap();
        let obj = format!("{name}.o");
        let out = Command::new("llvm-mc")
            .args(["-filetype=obj", "-triple", triple, &format!("{name}.s"), "-o", &obj])
            .current_dir(&self.dir)
            .output()
            .unwrap();
        assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
        obj
    }

    /// bald run as `flavor` (`ld` or `ld.lld`).
    fn run(&self, flavor: &str, args: &[&str]) -> Output {
        Command::new(self.path(flavor)).args(args).current_dir(&self.dir).env("BALD_CACHE", "0").output().unwrap()
    }

    fn link(&self, flavor: &str, args: &[&str]) {
        let out = self.run(flavor, args);
        assert!(out.status.success(), "{flavor} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    fn readelf(&self, args: &[&str], image: &str) -> String {
        let out = Command::new("llvm-readelf").args(args).arg(self.path(image)).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    }

    /// `(name, size, alignment)` of every section.
    fn sections(&self, image: &str) -> Vec<(String, u64, u64)> {
        self.readelf(&["-SW"], image)
            .lines()
            .filter_map(|line| {
                let rest = line.trim_start().strip_prefix('[')?;
                let (index, rest) = rest.split_once(']')?;
                index.trim().parse::<u32>().ok()?;
                let f: Vec<&str> = rest.split_whitespace().collect();
                (f.len() >= 9)
                    .then(|| (f[0].to_owned(), u64::from_str_radix(f[4], 16).unwrap(), f[f.len() - 1].parse().unwrap()))
            })
            .collect()
    }

    fn section(&self, image: &str, name: &str) -> Option<(u64, u64)> {
        self.sections(image).into_iter().find(|s| s.0 == name).map(|s| (s.1, s.2))
    }

    /// The type names of every dynamic relocation.
    fn dynamic_relocation_types(&self, image: &str) -> Vec<String> {
        self.readelf(&["-rW"], image)
            .lines()
            .filter_map(|line| {
                let f: Vec<&str> = line.split_whitespace().collect();
                u64::from_str_radix(f.first()?, 16).ok()?;
                f.get(2).filter(|t| t.starts_with("R_")).map(|t| (*t).to_owned())
            })
            .collect()
    }
}

/// Severity: wrong-output (low).
///
/// Reference: GNU ld 2.44 and LLD 23 give the output `.eh_frame` the largest
/// alignment of its input sections, which on every ELFCLASS32 target is 4
/// (i386, m68k, SH-4 and the rest: `sh_addralign` 4 for crt1.o's, GCC's and
/// LLVM's `.eh_frame`). Repro: an m68k (or i386) object with one CFI
/// procedure, `ld -shared e.o`: GNU and LLD `.eh_frame` align 4, bald 8 in
/// both personalities (the address is padded to 8 and the header claims 8).
/// Offending code: `crates/bald-layout-unwind/src/lib.rs` `attach_eh_frame`
/// (`let payload_alignment = 8;` whatever the class or the inputs).
#[test]
fn a34_minorarch_01_eh_frame_keeps_word_alignment_on_elfclass32() {
    if !tools() {
        return;
    }
    let case = Case::new();
    let obj =
        case.asm("m68k-linux-gnu", "e", ".text\n.globl f\n.type f,@function\nf:\n.cfi_startproc\n rts\n.cfi_endproc\n");
    assert_eq!(case.section(&obj, ".eh_frame").map(|s| s.1), Some(4), "input alignment");
    for flavor in ["ld", "ld.lld"] {
        let out = format!("e-{flavor}.so");
        case.link(flavor, &["-shared", &obj, "-o", &out]);
        assert_eq!(case.section(&out, ".eh_frame").map(|s| s.1), Some(4), "{flavor}: .eh_frame sh_addralign");
    }
}

/// The extreme code model's general- and local-dynamic sequences: the
/// `pcalau12i` names the tls_index pair (`TLS_GD_PC_HI20`/`TLS_LD_PC_HI20`)
/// and the other three instructions build the rest of the same offset with
/// the GOT relocations `GOT_PC_LO12`, `GOT64_PC_LO20`, `GOT64_PC_HI12`.
const LOONGARCH_EXTREME_GD_LD: &str = "\
	.text
	.globl f
f:
	pcalau12i $a0, %gd_pc_hi20(g)
	addi.d $t0, $zero, %got_pc_lo12(g)
	lu32i.d $t0, %got64_pc_lo20(g)
	lu52i.d $t0, $t0, %got64_pc_hi12(g)
	add.d $a0, $a0, $t0
	pcalau12i $a0, %ld_pc_hi20(l)
	addi.d $t0, $zero, %got_pc_lo12(l)
	lu32i.d $t0, %got64_pc_lo20(l)
	lu52i.d $t0, $t0, %got64_pc_hi12(l)
	add.d $a0, $a0, $t0
	ret
	.section .tdata,\"awT\",@progbits
	.globl g
g:	.word 1
l:	.word 2
";

/// Severity: wrong-output (low).
///
/// Reference: GNU ld 2.44 and LLD 23 allocate only the tls_index pair for an
/// extreme-code-model GD/LD access: the low halves (`GOT_PC_LO12`,
/// `GOT64_PC_LO20`, `GOT64_PC_HI12`) complete the high part's offset to that
/// pair. A34-RELOC-03 fixed `GOT_PC_LO12`; the 64-bit halves still ask for an
/// address slot of the TLS symbol. Repro: `ld -shared x.o` of the sequence
/// above: GNU `.got` 0x28 (header + two pairs), LLD 0x20 (two pairs), and
/// relocations DTPMOD64/DTPREL64 g + DTPMOD64; bald adds two dead slots (16
/// bytes) in both personalities, one an unrelocated link-time address of `g`
/// and one an `R_LARCH_RELATIVE` to `l`'s `.tdata` address. Offending code:
/// `crates/bald-reloc-scan-loongarch64/src/lib.rs` `scan` (the
/// `R_LARCH_GOT64_PC_LO20 | R_LARCH_GOT64_PC_HI12 | ... => out.got_address(s)`
/// arm, which does not look at the symbol type; the absolute forms
/// `GOT_LO12`/`GOT64_LO20`/`GOT64_HI12` share it).
#[test]
fn a34_minorarch_02_loongarch_extreme_tls_gd_ld_halves_allocate_no_address_slot() {
    if !tools() {
        return;
    }
    let case = Case::new();
    let obj = case.asm("loongarch64-linux-gnu", "x", LOONGARCH_EXTREME_GD_LD);
    for (flavor, got_size) in [("ld", 0x28), ("ld.lld", 0x20)] {
        let out = format!("x-{flavor}.so");
        case.link(flavor, &["-shared", &obj, "-o", &out]);
        let relocs = case.dynamic_relocation_types(&out);
        assert!(!relocs.iter().any(|r| r == "R_LARCH_RELATIVE"), "{flavor}: {relocs:?}");
        assert_eq!(relocs.len(), 3, "{flavor}: {relocs:?}");
        assert_eq!(case.section(&out, ".got").map(|s| s.0), Some(got_size), "{flavor}: .got size");
    }
}

impl Case {
    /// `(type, binding, section index, name)` rows of `.symtab` naming `name`.
    fn symtab(&self, image: &str, name: &str) -> Vec<(String, String, String)> {
        let text = self.readelf(&["-sW"], image);
        let mut in_symtab = false;
        let mut rows = Vec::new();
        for line in text.lines() {
            if line.starts_with("Symbol table") {
                in_symtab = line.contains("'.symtab'");
                continue;
            }
            let f: Vec<&str> = line.split_whitespace().collect();
            if in_symtab && f.len() >= 8 && f[7] == name {
                rows.push((f[3].to_owned(), f[4].to_owned(), f[6].to_owned()));
            }
        }
        rows
    }

    /// The index of the section called `name`, as `.symtab` prints it.
    fn section_index(&self, image: &str, name: &str) -> String {
        self.readelf(&["-SW"], image)
            .lines()
            .find_map(|line| {
                let rest = line.trim_start().strip_prefix('[')?;
                let (index, rest) = rest.split_once(']')?;
                (rest.split_whitespace().next() == Some(name)).then(|| index.trim().to_owned())
            })
            .unwrap_or_else(|| panic!("{image} has no {name}"))
    }
}

/// A LoongArch library defining `ext`, and an executable calling it through
/// the PLT, with one CFI procedure.
fn loongarch_plt_call(case: &Case) -> String {
    let lib = case.asm("loongarch64-linux-gnu", "lib", ".text\n.globl ext\n.type ext,@function\next:\n ret\n");
    case.link("ld", &["-shared", "-soname", "libext.so", &lib, "-o", "libext.so"]);
    case.asm(
        "loongarch64-linux-gnu",
        "main",
        ".text\n.globl _start\n.type _start,@function\n_start:\n.cfi_startproc\n bl ext\n ret\n.cfi_endproc\n",
    )
}

/// Severity: wrong-output (low).
///
/// Reference: GNU ld 2.44's LoongArch backend sets `want_plt_sym`
/// (bfd/elfnn-loongarch.c `elf_backend_want_plt_sym 1`), so every output with
/// a `.plt` lists `_PROCEDURE_LINKAGE_TABLE_` (LOCAL OBJECT, value the start
/// of `.plt`) in `.symtab`, as it lists `_GLOBAL_OFFSET_TABLE_` (which bald
/// already does after A34-ARCHDYN-02). LLD 23 defines neither. Repro: an
/// executable calling a library function, `ld main.o libext.so`: GNU
/// `.symtab` has `_PROCEDURE_LINKAGE_TABLE_` in `.plt`; bald's GNU mode has
/// none (executables, PIEs and shared libraries alike). Offending code:
/// `crates/bald-elf-reserved-symbols/src/lib.rs` (the GNU linkage symbols of
/// the dynamic sections stop at `_GLOBAL_OFFSET_TABLE_`/`_DYNAMIC`).
#[test]
fn a34_minorarch_04_gnu_loongarch_lists_the_procedure_linkage_table_symbol() {
    if !tools() {
        return;
    }
    let case = Case::new();
    let main = loongarch_plt_call(&case);
    case.link("ld", &[&main, "libext.so", "-o", "plt.out"]);
    let plt = case.section_index("plt.out", ".plt");
    assert_eq!(
        case.symtab("plt.out", "_PROCEDURE_LINKAGE_TABLE_"),
        [("OBJECT".to_owned(), "LOCAL".to_owned(), plt)],
        "GNU ld 2.44 defines _PROCEDURE_LINKAGE_TABLE_ at .plt"
    );
}

/// Severity: wrong-output (low).
///
/// Reference: with `--eh-frame-hdr` GNU ld (2.42 and 2.44 on LoongArch, every
/// output kind; on x86-64 2.44 likewise and 2.42 in static links) defines
/// `__GNU_EH_FRAME_HDR` as a LOCAL symbol at the start of `.eh_frame_hdr`,
/// whether or not an input names it (ld/emultempl/elf.em). LLD 23 does not.
/// Repro: `ld --eh-frame-hdr main.o libext.so` (also `-static`, `-pie`,
/// `-shared`): GNU `.symtab` lists `__GNU_EH_FRAME_HDR` in `.eh_frame_hdr`;
/// bald's GNU mode only defines it for an input that references it.
/// Offending code: `crates/bald-elf-reserved-symbols/src/lib.rs`
/// (`__GNU_EH_FRAME_HDR` is reference-driven).
#[test]
fn a34_minorarch_05_gnu_eh_frame_hdr_symbol_is_always_listed() {
    if !tools() {
        return;
    }
    let case = Case::new();
    let main = loongarch_plt_call(&case);
    case.link("ld", &["--eh-frame-hdr", &main, "libext.so", "-o", "hdr.out"]);
    let hdr = case.section_index("hdr.out", ".eh_frame_hdr");
    assert_eq!(
        case.symtab("hdr.out", "__GNU_EH_FRAME_HDR"),
        [("NOTYPE".to_owned(), "LOCAL".to_owned(), hdr)],
        "GNU ld defines __GNU_EH_FRAME_HDR at .eh_frame_hdr"
    );
}
