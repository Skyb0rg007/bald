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

/// A section of a hand-made ELF32 relocatable object: name, `sh_type`,
/// `sh_flags`, contents.
type Section<'a> = (&'a str, u32, u32, Vec<u8>);
/// A global symbol: name, `st_info`, section index (1-based into the
/// sections, 0 for undefined), value.
type Symbol<'a> = (&'a str, u8, u16, u32);
/// A relocation: section index (1-based), offset, symbol index (1-based),
/// type, addend.
type Reloc = (usize, u32, u32, u32, i32);

const SHT_PROGBITS: u32 = 1;
const SHF_WA: u32 = 0x3;
const SHF_AX: u32 = 0x6;
const GLOBAL_OBJECT: u8 = 0x11;
const GLOBAL_FUNC: u8 = 0x12;

/// A minimal ELF32 RELA relocatable object for `machine` in either byte
/// order (LLVM MC has no SuperH assembler and cannot spell most m68k GOT
/// relocations). Every symbol is global.
fn elf32_object(
    big: bool,
    machine: u16,
    sections: &[Section<'_>],
    symbols: &[Symbol<'_>],
    relocs: &[Reloc],
) -> Vec<u8> {
    let h16 = |v: u16| if big { v.to_be_bytes() } else { v.to_le_bytes() };
    let w32 = |v: u32| if big { v.to_be_bytes() } else { v.to_le_bytes() };
    let mut shstr = vec![0u8];
    let name = |table: &mut Vec<u8>, s: &str| -> u32 {
        let at = table.len() as u32;
        table.extend_from_slice(s.as_bytes());
        table.push(0);
        at
    };
    let mut strtab = vec![0u8];
    let mut symtab = vec![0u8; 16];
    for &(sym, info, shndx, value) in symbols {
        let n = name(&mut strtab, sym);
        symtab.extend_from_slice(&w32(n));
        symtab.extend_from_slice(&w32(value));
        symtab.extend_from_slice(&w32(0));
        symtab.extend_from_slice(&[info, 0]);
        symtab.extend_from_slice(&h16(shndx));
    }
    // (name, type, flags, link, info, align, entsize, bytes)
    type Header = (u32, u32, u32, u32, u32, u32, u32, Vec<u8>);
    let mut headers: Vec<Header> = Vec::new();
    for (sec, kind, flags, bytes) in sections {
        let n = name(&mut shstr, sec);
        headers.push((n, *kind, *flags, 0, 0, 4, 0, bytes.clone()));
    }
    let symtab_index = (sections.len() + 1 + sections.len()) as u32;
    for (index, (sec, ..)) in sections.iter().enumerate() {
        let mut bytes = Vec::new();
        for &(_, offset, sym, kind, addend) in relocs.iter().filter(|r| r.0 == index + 1) {
            bytes.extend_from_slice(&w32(offset));
            bytes.extend_from_slice(&w32((sym << 8) | kind));
            bytes.extend_from_slice(&w32(addend as u32));
        }
        let n = name(&mut shstr, &format!(".rela{sec}"));
        headers.push((n, 4, 0x40, symtab_index, index as u32 + 1, 4, 12, bytes));
    }
    let n = name(&mut shstr, ".symtab");
    headers.push((n, 2, 0, symtab_index + 1, 1, 4, 16, symtab));
    let n = name(&mut shstr, ".strtab");
    headers.push((n, 3, 0, 0, 0, 1, 0, strtab));
    let n = name(&mut shstr, ".shstrtab");
    headers.push((n, 3, 0, 0, 0, 1, 0, shstr));
    let mut out = vec![0u8; 52];
    let mut offsets = Vec::new();
    for header in &headers {
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
        offsets.push(out.len() as u32);
        out.extend_from_slice(&header.7);
    }
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
    let shoff = out.len() as u32;
    out.extend_from_slice(&[0; 40]);
    for (header, offset) in headers.iter().zip(&offsets) {
        let (n, kind, flags, link, info, align, entsize, bytes) = header;
        for v in [*n, *kind, *flags, 0, *offset, bytes.len() as u32, *link, *info, *align, *entsize] {
            out.extend_from_slice(&w32(v));
        }
    }
    let shnum = headers.len() as u16 + 1;
    let mut ehdr = vec![0x7f, b'E', b'L', b'F', 1, if big { 2 } else { 1 }, 1, 0];
    ehdr.resize(16, 0);
    ehdr.extend_from_slice(&h16(1));
    ehdr.extend_from_slice(&h16(machine));
    for v in [1, 0, 0, shoff, 0] {
        ehdr.extend_from_slice(&w32(v));
    }
    for v in [52, 0, 0, 40, shnum, shnum - 1] {
        ehdr.extend_from_slice(&h16(v));
    }
    out[..52].copy_from_slice(&ehdr);
    out
}

const EM_68K: u16 = 4;
const R_68K_GOT32O: u32 = 10;
const R_68K_GOT8O: u32 = 12;

/// Severity: wrong-decision (valid link refused).
///
/// Reference: GNU ld 2.44 (bfd/elf32-m68k.c `elf_m68k_finalize_got_offsets`)
/// lays the GOT out by the narrowest field that names each slot: entries a
/// `GOT8O`/`TLS_*8` relocation names first, then the 16-bit ones, then the
/// 32-bit ones, so a narrow offset reaches its slot however many wide ones
/// the link has. bald allocates slots in encounter order, so the narrow
/// offset overflows. Repro: 40 symbols named by `R_68K_GOT32O` then one by
/// `R_68K_GOT8O`, `ld -shared`: GNU puts `z`'s slot at GOT+12 and links;
/// bald fails "relocation R_68K_GOT8O against `z` is out of range: 160". The
/// same happens with `-fpic` (GOT16O) code beside `-fPIC`/`-mxgot` code once
/// 8192 wide slots precede (GNU links 8300 GOT32O + one GOT16O; bald fails
/// at 33200). Offending code: GOT slot allocation order for m68k
/// (`crates/bald-reloc-scan-m68k/src/lib.rs` `scan` demands slots in
/// relocation order; nothing sorts them by field width).
#[test]
fn a34_minorarch_06_m68k_narrow_got_offsets_get_the_first_slots() {
    let case = Case::new();
    let count = 40u32;
    let mut text = vec![0u8; count as usize * 4 + 4];
    text[count as usize * 4 + 2..].copy_from_slice(&[0x4e, 0x75]); // rts
    let names: Vec<String> = (1..=count).map(|i| format!("s{i}")).collect();
    let mut symbols: Vec<Symbol<'_>> = vec![("f", GLOBAL_FUNC, 1, 0)];
    symbols.extend(names.iter().enumerate().map(|(i, n)| (n.as_str(), GLOBAL_OBJECT, 2, i as u32 * 4)));
    symbols.push(("z", GLOBAL_OBJECT, 2, count * 4));
    let mut relocs: Vec<Reloc> = (0..count).map(|i| (1, i * 4, i + 2, R_68K_GOT32O, 0)).collect();
    relocs.push((1, count * 4, count + 2, R_68K_GOT8O, 0));
    let object = elf32_object(
        true,
        EM_68K,
        &[(".text", SHT_PROGBITS, SHF_AX, text), (".data", SHT_PROGBITS, SHF_WA, vec![0; count as usize * 4 + 4])],
        &symbols,
        &relocs,
    );
    std::fs::write(case.path("got8.o"), object).unwrap();
    for flavor in ["ld", "ld.lld"] {
        case.link(flavor, &["-m", "m68kelf", "-shared", "got8.o", "-o", "got8.so"]);
    }
}

impl Case {
    /// `(type, symbol)` of every dynamic relocation (by number for SH, which
    /// llvm-readelf cannot name).
    fn dynamic_relocations(&self, image: &str) -> Vec<(String, String)> {
        self.readelf(&["-rW"], image)
            .lines()
            .filter_map(|line| {
                let f: Vec<&str> = line.split_whitespace().collect();
                u64::from_str_radix(f.first()?, 16).ok()?;
                let info = u64::from_str_radix(f.get(1)?, 16).ok()?;
                let kind = f.get(2).filter(|t| t.starts_with("R_")).map_or_else(
                    || (if f[1].len() == 8 { info & 0xff } else { info & 0xffff_ffff }).to_string(),
                    |t| (*t).to_owned(),
                );
                let symbol = f.get(4).filter(|s| !s.starts_with('+')).map_or_else(String::new, |s| (*s).to_owned());
                Some((kind, symbol))
            })
            .collect()
    }
}

/// Severity: wrong-output (low; one loader relocation per access).
///
/// Reference: in an executable the module ID of the executable's own TLS
/// block is 1, which LLD 23 always writes as a constant (no
/// `R_*_TLS_DTPMOD*`), as does GNU ld 2.44 on LoongArch for every executable
/// (bfd/elfnn-loongarch.c) and on SH-4 for position-dependent ones
/// (`bfd_link_pic` gates the record there). bald writes a symbol-less
/// DTPMOD record for every own-module tls_index (GD of a local or
/// non-preemptible variable, and the LD module pair) of a dynamically linked
/// executable, except on RISC-V and ARM. Repro: LoongArch `pcalau12i
/// %gd_pc_hi20(g)`/`%ld_pc_hi20(l)` on the executable's own `g` and `l`
/// plus one on a library's `e`, `ld --no-relax -dynamic-linker /lib/ld.so
/// x.o libe.so` (PIE or not): GNU and LLD write only `DTPMOD64 e` and
/// `DTPREL64 e`; bald adds two `R_LARCH_TLS_DTPMOD64` with symbol 0, in both
/// personalities (gcc `-fPIC` code without relaxation shows the same, and so
/// does SH-4 `-no-pie` against GNU). Offending code:
/// `crates/bald-output-dyn-records/src/tls.rs` `write` (`GotEntry::TlsIndex`
/// without a dynamic symbol and `GotEntry::TlsLdIndex`: `dynamic.loader &&
/// (layout.shared || !(riscv || arm))`).
#[test]
fn a34_minorarch_07_executable_own_tls_module_id_is_a_constant() {
    if !tools() {
        return;
    }
    let case = Case::new();
    let lib = case.asm(
        "loongarch64-linux-gnu",
        "tlslib",
        ".section .tdata,\"awT\",@progbits\n.globl e\n.type e,@object\ne:\n .word 5\n",
    );
    case.link("ld", &["-shared", "-soname", "libe.so", &lib, "-o", "libe.so"]);
    let main = case.asm(
        "loongarch64-linux-gnu",
        "tlsmain",
        "\t.text\n\t.type e,@tls_object\n\t.globl _start\n_start:\n\
         \tpcalau12i $a0, %gd_pc_hi20(g)\n\taddi.d $a0, $a0, %got_pc_lo12(g)\n\
         \tpcalau12i $a0, %ld_pc_hi20(l)\n\taddi.d $a0, $a0, %got_pc_lo12(l)\n\
         \tpcalau12i $a0, %gd_pc_hi20(e)\n\taddi.d $a0, $a0, %got_pc_lo12(e)\n\tret\n\
         \t.section .tdata,\"awT\",@progbits\n\t.globl g\ng:\t.word 1\nl:\t.word 2\n",
    );
    for flavor in ["ld", "ld.lld"] {
        for pie in [&[][..], &["-pie"][..]] {
            let mut args =
                vec!["--no-relax", "-dynamic-linker", "/lib/ld.so", main.as_str(), "libe.so", "-o", "tls.out"];
            args.extend_from_slice(pie);
            case.link(flavor, &args);
            let mut tls: Vec<(String, String)> =
                case.dynamic_relocations("tls.out").into_iter().filter(|r| r.0.contains("TLS")).collect();
            tls.sort();
            assert_eq!(
                tls,
                [
                    ("R_LARCH_TLS_DTPMOD64".to_owned(), "e".to_owned()),
                    ("R_LARCH_TLS_DTPREL64".to_owned(), "e".to_owned())
                ],
                "{flavor} {pie:?}: the executable's own module ID needs no loader record"
            );
        }
    }
}

impl Case {
    /// The bytes of section `name`, from `llvm-readelf -x`.
    fn section_bytes(&self, image: &str, name: &str) -> Vec<u8> {
        let mut bytes = Vec::new();
        for line in self.readelf(&["-x", name], image).lines() {
            let Some(rest) = line.trim_start().strip_prefix("0x") else { continue };
            for word in rest.split_whitespace().skip(1).take(4) {
                if word.len() % 2 != 0 || !word.bytes().all(|b| b.is_ascii_hexdigit()) {
                    break;
                }
                bytes.extend((0..word.len()).step_by(2).map(|i| u8::from_str_radix(&word[i..i + 2], 16).unwrap()));
            }
        }
        bytes
    }
}

/// Severity: wrong-output (an unguarded call of a missing weak function
/// hangs instead of faulting).
///
/// Reference: GNU ld 2.44 (bfd/elfnn-loongarch.c `loongarch_elf_relocate_section`,
/// "A call to an undefined weak symbol is converted to 0") rewrites a call or
/// tail call (`R_LARCH_B26`, `R_LARCH_CALL36`) to an undefined weak symbol
/// that has no PLT entry into a jump to address 0: `bl w` → `jirl $ra,
/// $zero, 0`, `b w` → `jirl $zero, $zero, 0`, and `call36`/`tail36` keep
/// `pcaddu18i` but their `jirl` gets `$zero` as base. bald's GNU mode writes
/// branch-to-self instead (`bl 0`, `b 0`, `jirl $ra, $ra, 0`), so a call the
/// program forgot to guard with `if (w)` spins forever where GNU's output
/// faults at address 0. Repro: `bl w; b w; call36 w; tail36 $t0, w` with
/// `.weak w`, `ld --no-relax -o x x.o` (static or dynamic, non-PIE).
/// Offending code: `crates/bald-output-apply-loongarch64/src/lib.rs`
/// `apply_section` (the branch arm: "GNU leaves an unresolved weak branch at
/// its site", `d = 0`).
#[test]
fn a34_minorarch_08_gnu_loongarch_call_of_undefined_weak_jumps_to_zero() {
    if !tools() {
        return;
    }
    let case = Case::new();
    let obj = case.asm(
        "loongarch64-linux-gnu",
        "weakcall",
        ".text\n.globl _start\n_start:\n bl w\n b w\n pcaddu18i $ra, %call36(w)\n jirl $ra, $ra, 0\n\
         pcaddu18i $t0, %call36(w)\n jr $t0\n.weak w\n",
    );
    case.link("ld", &["--no-relax", &obj, "-o", "weakcall.out"]);
    let text = case.section_bytes("weakcall.out", ".text");
    let words: Vec<u32> = text.as_chunks::<4>().0.iter().take(6).map(|&w| u32::from_le_bytes(w)).collect();
    assert_eq!(
        words,
        [0x4c00_0001, 0x4c00_0000, 0x1e00_0001, 0x4c00_0001, 0x1e00_000c, 0x4c00_0000],
        "GNU ld 2.44: jirl $ra,$zero,0; jr $zero; pcaddu18i $ra,0; jirl $ra,$zero,0; pcaddu18i $t0,0; jr $zero"
    );
}

/// GNU's narrow-first rule is link-wide, including dense slot indices.
#[test]
fn m68k_narrow_got_widths_reorder_dense_slots_across_inputs() {
    let case = Case::new();
    let count = 8300u32;
    let names: Vec<String> = (0..count).map(|i| format!("wide{i}")).collect();
    let mut symbols = vec![("wide", GLOBAL_FUNC, 1, 0)];
    symbols.extend(names.iter().enumerate().map(|(i, n)| (n.as_str(), GLOBAL_OBJECT, 2, i as u32 * 4)));
    symbols.extend([("z8", GLOBAL_OBJECT, 2, count * 4), ("z16", GLOBAL_OBJECT, 2, count * 4 + 4)]);
    let relocs: Vec<_> = (0..count).map(|i| (1, i * 4, i + 2, R_68K_GOT32O, 0)).collect();
    let wide = elf32_object(
        true,
        EM_68K,
        &[
            (".text", SHT_PROGBITS, SHF_AX, vec![0; count as usize * 4]),
            (".data", SHT_PROGBITS, SHF_WA, vec![0; count as usize * 4 + 8]),
        ],
        &symbols,
        &relocs,
    );
    std::fs::write(case.path("wide.o"), wide).unwrap();
    let narrow = elf32_object(
        true,
        EM_68K,
        &[(".text", SHT_PROGBITS, SHF_AX, vec![0, 0, 0, 0, 0x4e, 0x75])],
        &[("narrow", GLOBAL_FUNC, 1, 0), ("z8", GLOBAL_OBJECT, 0, 0), ("z16", GLOBAL_OBJECT, 0, 0)],
        &[(1, 0, 2, R_68K_GOT8O, 0), (1, 2, 3, 11, 0)],
    );
    std::fs::write(case.path("narrow.o"), narrow).unwrap();
    for flavor in ["ld", "ld.lld"] {
        case.link(flavor, &["-m", "m68kelf", "-shared", "wide.o", "narrow.o", "-o", "widths.so"]);
        let records = case.readelf(&["-rW"], "widths.so");
        let slot = |name| {
            records
                .lines()
                .find_map(|line| {
                    let fields: Vec<_> = line.split_whitespace().collect();
                    (fields.get(4).copied() == Some(name)).then(|| u64::from_str_radix(fields[0], 16).unwrap())
                })
                .unwrap()
        };
        assert!(slot("z8") < slot("z16") && slot("z16") < slot("wide0"), "{flavor}: {records}");
    }
}
