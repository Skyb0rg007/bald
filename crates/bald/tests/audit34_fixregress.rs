#![cfg(target_os = "linux")]
//! Round-4 audit of the repairs landed on main for audit-34 bugs: each test
//! is a neighbour of a repaired case (another target, output kind or input
//! shape) that the repair left wrong, or a case the repair broke. Each
//! names the commit it comes from. References: GNU ld 2.42 (Ubuntu
//! binutils) and 2.44 cross linkers, LLD 23.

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

    fn write(&self, name: &str, bytes: &[u8]) -> String {
        std::fs::write(self.path(name), bytes).unwrap();
        name.to_owned()
    }

    /// bald run as `flavor` (`ld` or `ld.lld`).
    fn run(&self, flavor: &str, args: &[&str]) -> Output {
        Command::new(self.path(flavor)).args(args).current_dir(&self.dir).env("BALD_CACHE", "0").output().unwrap()
    }

    fn ld(&self, args: &[&str]) {
        let out = self.run("ld", args);
        assert!(out.status.success(), "ld {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    fn readelf(&self, args: &[&str], image: &str) -> String {
        let out = Command::new("llvm-readelf").args(args).arg(self.path(image)).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    }

    /// `(name, alignment)` of every section.
    fn section_aligns(&self, image: &str) -> Vec<(String, u64)> {
        self.readelf(&["-SW"], image)
            .lines()
            .filter_map(|line| {
                let rest = line.trim_start().strip_prefix('[')?;
                let (index, rest) = rest.split_once(']')?;
                index.trim().parse::<u32>().ok()?;
                let f: Vec<&str> = rest.split_whitespace().collect();
                (f.len() >= 9).then(|| (f[0].to_owned(), f[f.len() - 1].parse().unwrap()))
            })
            .collect()
    }

    /// Fields of the symbol-table rows (`-s` with `.symtab` only, or
    /// `--dyn-syms`) naming `name`.
    fn symbol(&self, image: &str, table: &str, name: &str) -> Option<Vec<String>> {
        let text = self.readelf(&[table, "-W"], image);
        let mut in_table = table == "--dyn-syms";
        for line in text.lines() {
            if line.starts_with("Symbol table") {
                in_table = table == "--dyn-syms" || line.contains("'.symtab'");
                continue;
            }
            let f: Vec<String> = line.split_whitespace().map(str::to_owned).collect();
            if in_table && f.len() >= 8 && f.last().is_some_and(|n| n == name) {
                return Some(f);
            }
        }
        None
    }

    /// `(type number, symbol)` of every dynamic relocation (by number:
    /// llvm-readelf has no names for SH relocations).
    fn dynamic_relocations(&self, image: &str) -> Vec<(u64, String)> {
        self.readelf(&["-rW"], image)
            .lines()
            .filter_map(|line| {
                let f: Vec<&str> = line.split_whitespace().collect();
                u64::from_str_radix(f.first()?, 16).ok()?;
                let info = u64::from_str_radix(f.get(1)?, 16).ok()?;
                let kind = if f[1].len() == 8 { info & 0xff } else { info & 0xffff_ffff };
                Some((kind, f.get(4).map(|s| (*s).to_owned()).unwrap_or_default()))
            })
            .collect()
    }
}

/// A minimal ELF32 little-endian SH-4 relocatable object (LLVM has no SH
/// assembler). `sections` are `(name, sh_type, sh_flags, bytes)`; symbols
/// are `(name, st_info, section index (1-based into sections, 0 = UND),
/// value, size)`, all global; relocations are `(section index, offset,
/// symbol index (1-based), type)` with addend 0.
fn sh4_object(
    sections: &[(&str, u32, u32, &[u8])],
    symbols: &[(&str, u8, u16, u32, u32)],
    relocs: &[(usize, u32, u32, u32)],
) -> Vec<u8> {
    let mut shstr = vec![0u8];
    let mut name_off = |shstr: &mut Vec<u8>, name: &str| {
        let off = shstr.len() as u32;
        shstr.extend_from_slice(name.as_bytes());
        shstr.push(0);
        off
    };
    // (name offset, type, flags, data, link, info, align, entsize)
    let mut headers: Vec<(u32, u32, u32, Vec<u8>, u32, u32, u32, u32)> = Vec::new();
    for (name, kind, flags, data) in sections {
        let n = name_off(&mut shstr, name);
        headers.push((n, *kind, *flags, data.to_vec(), 0, 0, 4, 0));
    }
    let symtab_index =
        (sections.len() + 1 + sections.iter().enumerate().filter(|(i, _)| relocs.iter().any(|r| r.0 == i + 1)).count())
            as u32;
    for (index, (name, ..)) in sections.iter().enumerate() {
        let entries: Vec<_> = relocs.iter().filter(|r| r.0 == index + 1).collect();
        if entries.is_empty() {
            continue;
        }
        let mut data = Vec::new();
        for (_, offset, symbol, kind) in entries {
            data.extend_from_slice(&offset.to_le_bytes());
            data.extend_from_slice(&((symbol << 8) | kind).to_le_bytes());
            data.extend_from_slice(&0i32.to_le_bytes());
        }
        let n = name_off(&mut shstr, &format!(".rela{name}"));
        headers.push((n, 4, 0x40, data, symtab_index, (index + 1) as u32, 4, 12));
    }
    let mut strtab = vec![0u8];
    let mut symtab = vec![0u8; 16];
    for (name, info, shndx, value, size) in symbols {
        let off = strtab.len() as u32;
        strtab.extend_from_slice(name.as_bytes());
        strtab.push(0);
        symtab.extend_from_slice(&off.to_le_bytes());
        symtab.extend_from_slice(&value.to_le_bytes());
        symtab.extend_from_slice(&size.to_le_bytes());
        symtab.push(*info);
        symtab.push(0);
        symtab.extend_from_slice(&shndx.to_le_bytes());
    }
    let n = name_off(&mut shstr, ".symtab");
    headers.push((n, 2, 0, symtab, symtab_index + 1, 1, 4, 16));
    let n = name_off(&mut shstr, ".strtab");
    headers.push((n, 3, 0, strtab, 0, 0, 1, 0));
    let n = name_off(&mut shstr, ".shstrtab");
    let shstrndx = headers.len() as u16 + 1;
    headers.push((n, 3, 0, Vec::new(), 0, 0, 1, 0));
    let last = headers.len() - 1;
    headers[last].3 = shstr;

    let mut out = vec![0u8; 52];
    let mut placed = Vec::new();
    for header in &headers {
        while out.len() % 4 != 0 {
            out.push(0);
        }
        placed.push(out.len() as u32);
        out.extend_from_slice(&header.3);
    }
    while out.len() % 4 != 0 {
        out.push(0);
    }
    let shoff = out.len() as u32;
    out.extend_from_slice(&[0u8; 40]);
    for (header, offset) in headers.iter().zip(&placed) {
        let (name, kind, flags, data, link, info, align, entsize) = header;
        for word in [*name, *kind, *flags, 0, *offset, data.len() as u32, *link, *info, *align, *entsize] {
            out.extend_from_slice(&word.to_le_bytes());
        }
    }
    let ident = [0x7f, b'E', b'L', b'F', 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    out[..16].copy_from_slice(&ident);
    let mut header = Vec::new();
    header.extend_from_slice(&1u16.to_le_bytes()); // ET_REL
    header.extend_from_slice(&42u16.to_le_bytes()); // EM_SH
    header.extend_from_slice(&1u32.to_le_bytes());
    header.extend_from_slice(&0u32.to_le_bytes()); // e_entry
    header.extend_from_slice(&0u32.to_le_bytes()); // e_phoff
    header.extend_from_slice(&shoff.to_le_bytes());
    header.extend_from_slice(&9u32.to_le_bytes()); // EF_SH4
    header.extend_from_slice(&52u16.to_le_bytes());
    header.extend_from_slice(&0u16.to_le_bytes());
    header.extend_from_slice(&0u16.to_le_bytes());
    header.extend_from_slice(&40u16.to_le_bytes());
    header.extend_from_slice(&(headers.len() as u16 + 1).to_le_bytes());
    header.extend_from_slice(&shstrndx.to_le_bytes());
    out[16..52].copy_from_slice(&header);
    out
}

const SHT_PROGBITS: u32 = 1;
const SHF_WA: u32 = 3;
const SHF_AX: u32 = 6;
const GLOBAL_FUNC: u8 = 0x12;
const GLOBAL_NOTYPE: u8 = 0x10;
const WEAK_NOTYPE: u8 = 0x20;
const R_SH_DIR32: u32 = 1;
const R_SH_PLT32: u32 = 161;
const R_SH_JMP_SLOT: u64 = 164;
/// SH-4 `nop; rts; nop` padding.
const SH_CODE: &[u8] = &[0x09, 0x00, 0x0b, 0x00, 0x09, 0x00, 0x09, 0x00];

/// An SH-4 shared library `libsh.so` defining the function `f`.
fn sh4_library(case: &Case) {
    let lib = sh4_object(&[(".text", SHT_PROGBITS, SHF_AX, SH_CODE)], &[("f", GLOBAL_FUNC, 1, 0, 2)], &[]);
    case.write("shlib.o", &lib);
    case.ld(&["-m", "shlelf_linux", "-shared", "-soname", "libsh.so", "shlib.o", "-o", "libsh.so"]);
}

/// An SH-4 executable whose `.text` holds `_start` and a word with
/// relocation `text_reloc` to `f` (if any), and whose `.data` holds a word
/// with `data_reloc` to `data_symbol` (if any).
fn sh4_main(case: &Case, text_reloc: Option<u32>, data: Option<(&str, u8, u32)>) -> String {
    let mut text = SH_CODE.to_vec();
    text.extend_from_slice(&[0; 4]);
    let mut symbols = vec![("_start", GLOBAL_NOTYPE, 1u16, 0u32, 0u32)];
    let mut relocs = Vec::new();
    if let Some(kind) = text_reloc {
        symbols.push(("f", GLOBAL_NOTYPE, 0, 0, 0));
        relocs.push((1, 8, symbols.len() as u32, kind));
    }
    if let Some((name, info, kind)) = data {
        symbols.push((name, info, 0, 0, 0));
        relocs.push((2, 0, symbols.len() as u32, kind));
    }
    let object = sh4_object(
        &[(".text", SHT_PROGBITS, SHF_AX, &text), (".data", SHT_PROGBITS, SHF_WA, &[0; 4])],
        &symbols,
        &relocs,
    );
    case.write("shmain.o", &object)
}

/// Severity: wrong-output (low).
///
/// Incomplete repair of A34-GNUDEFAULT-10 (commit 3d692d441e, "Complete
/// audit fixes for dynamic metadata and GNU default layout"): GNU ld 2.42
/// and 2.44 give `.plt` `sh_addralign` 4 on ARM, s390x, m68k and SH-4 (the
/// ledger entry names all four). The repair keys the 4-byte alignment off
/// `PltProtection::arm_got` (ARM GNU only), so s390x, m68k and SH-4 keep
/// 16. Repro: a library defining `f`; an executable calling it through the
/// PLT (`brasl %r14,f@PLT`, `jsr f@PLT`, SH `.long f@PLT`); `ld m.o l.so`:
/// GNU `.plt` align 4, bald 16. Offending code:
/// `crates/bald-layout-dyn-plt/src/lib.rs` `configure_plt_relocations`
/// (`payload_alignment = if protection.arm_got { 4 } else { 16 }`).
#[test]
fn gnu_plt_is_word_aligned_on_s390x_m68k_and_sh4() {
    if !tools() {
        return;
    }
    let case = Case::new();
    let mut aligns = Vec::new();
    for (tag, triple, call) in
        [("s390x", "s390x-linux-gnu", "brasl %r14, f@PLT"), ("m68k", "m68k-linux-gnu", "jsr f@PLT")]
    {
        case.asm(triple, &format!("{tag}-lib"), ".text\n.globl f\n.type f,@function\nf:\n nop\n");
        let lib = format!("lib{tag}.so");
        case.ld(&["-shared", "-soname", &lib, &format!("{tag}-lib.o"), "-o", &lib]);
        case.asm(triple, &format!("{tag}-main"), &format!(".text\n.globl _start\n_start:\n {call}\n"));
        let exe = format!("{tag}.out");
        case.ld(&[&format!("{tag}-main.o"), &lib, "-o", &exe]);
        aligns.push((tag, case.section_aligns(&exe).into_iter().find(|(name, _)| name == ".plt")));
    }
    sh4_library(&case);
    let main = sh4_main(&case, Some(R_SH_PLT32), None);
    case.ld(&["-m", "shlelf_linux", &main, "libsh.so", "-o", "sh4.out"]);
    aligns.push(("sh4", case.section_aligns("sh4.out").into_iter().find(|(name, _)| name == ".plt")));
    for (tag, plt) in &aligns {
        assert_eq!(plt.as_ref().map(|p| p.1), Some(4), "{tag}: GNU ld gives .plt sh_addralign 4: {aligns:?}");
    }
}

/// Severity: wrong-output (low; read-only data mapped executable).
///
/// Incomplete repair of A34-GNUDEFAULT-07 (commit 3d692d441e): with the
/// page gap before an over-aligned section bald now starts a new PT_LOAD,
/// as GNU ld does, but under `-z noseparate-code` (where `.text` and
/// `.rodata` share one `R E` segment) the split-off LOAD that holds only
/// `.rodata` keeps the code segment's `R E` flags. GNU ld 2.42/2.44 give a
/// LOAD the union of its own sections' flags: `R` for `.rodata` alone.
/// Repro: `.text` + `.rodata` with `.p2align 13` + `.data`, `ld -z
/// noseparate-code a.o`: GNU `LOAD 0x2000 0x402000 ... R 0x2000`, bald `R E`.
/// Offending code: segment planning in
/// `crates/bald-layout-builtin-segments/src/lib.rs` (`layout_reusing`;
/// the split segment inherits the flags of the segment it was cut from).
#[test]
fn noseparate_code_split_rodata_load_is_not_executable() {
    if !tools() {
        return;
    }
    let case = Case::new();
    let obj = case.asm(
        "x86_64-linux-gnu",
        "a",
        ".text\n.globl _start\n_start: nop\n.section .rodata,\"a\"\n.p2align 13\nr: .byte 1\n\
         .data\n.p2align 13\nd: .long 1\n",
    );
    case.ld(&["-z", "noseparate-code", &obj, "-o", "out"]);
    let rodata = case
        .readelf(&["-SW"], "out")
        .lines()
        .find(|line| line.contains(" .rodata "))
        .and_then(|line| line.split_whitespace().find(|f| f.len() == 16).map(|a| u64::from_str_radix(a, 16).unwrap()))
        .expect(".rodata address");
    let load = case
        .readelf(&["-lW"], "out")
        .lines()
        .find(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            f.first() == Some(&"LOAD")
                && f.get(2).is_some_and(|a| u64::from_str_radix(&a[2..], 16).ok() == Some(rodata))
        })
        .map(str::to_owned)
        .expect("a LOAD starts at .rodata");
    assert!(!load.contains(" E "), "GNU ld maps the .rodata-only LOAD R, not R E: {load}");
}

/// Severity: wrong-output (low; function-pointer identity relies on a
/// run-time symbolic relocation).
///
/// Incomplete repair of A34-ARCHDYN-03 (commit 3d692d441e,
/// `canonical_function_word` in `bald-layout-dyn-imports`): GNU ld 2.42 and
/// 2.44 give a library function named by a writable data word of a non-PIE
/// executable a canonical PLT entry (`R_SH_JMP_SLOT f`, `.dynsym` `f`
/// valued at the PLT entry, no `R_SH_DIR32`) on SH-4 as on the targets the
/// repair lists (AArch64, ARM, RISC-V, s390x, SPARC64, m68k). The list
/// omits SH-4, so bald writes `R_SH_DIR32 f` with `st_value` 0. Repro:
/// `libsh.so` defines `f`; `m.o` has `.data; .long f`; `ld -m shlelf_linux
/// m.o libsh.so`. Offending code: `crates/bald-layout-dyn-imports/src/lib.rs`
/// `classify` (`canonical_function_word` architecture list).
#[test]
fn sh4_data_word_to_a_library_function_uses_a_canonical_plt() {
    if !tools() {
        return;
    }
    let case = Case::new();
    sh4_library(&case);
    let main = sh4_main(&case, None, Some(("f", GLOBAL_NOTYPE, R_SH_DIR32)));
    case.ld(&["-m", "shlelf_linux", &main, "libsh.so", "-o", "out"]);
    let relocs = case.dynamic_relocations("out");
    assert_eq!(relocs, [(R_SH_JMP_SLOT, "f".to_owned())], "GNU ld: canonical PLT (R_SH_JMP_SLOT), no R_SH_DIR32");
}

/// Severity: wrong-output (low; function-pointer identity across modules).
///
/// Incomplete repair of A34-ARCHDYN-04 (commit 3d692d441e, which adds only
/// s390x to the GNU executable "canonical PLT" list in
/// `bald-layout-dyn-imports` `classify_executable`): GNU ld's m68k and SH
/// back ends ("Mark the symbol as undefined ... Leave the value alone",
/// `elf_m68k_finish_dynamic_symbol` / `sh_elf_finish_dynamic_symbol`) give
/// the undefined `.dynsym` entry of a function a non-PIE executable only
/// calls through its PLT the PLT entry's address, as on s390x and SPARC64.
/// bald writes `st_value` 0, so the loader resolves `&f` in a library to
/// the library's own body while the executable's own address-taking code
/// (if any later appears via the PLT) differs. Repro: `libm68k.so` defines
/// `f`; `m.o` `_start: jsr f@PLT`; `ld m.o libm68k.so`: GNU 2.42/2.44
/// `.dynsym` `f` = `.plt` entry (0x8000018c), bald 0. SH-4 likewise with
/// `R_SH_PLT32`. (PIE: 0 in both linkers.)
#[test]
fn m68k_and_sh4_plt_calls_give_the_undefined_symbol_its_plt_address() {
    if !tools() {
        return;
    }
    let case = Case::new();
    case.asm("m68k-linux-gnu", "lib", ".text\n.globl f\n.type f,@function\nf:\n nop\n");
    case.ld(&["-shared", "-soname", "libm68k.so", "lib.o", "-o", "libm68k.so"]);
    case.asm("m68k-linux-gnu", "main", ".text\n.globl _start\n_start:\n jsr f@PLT\n");
    case.ld(&["main.o", "libm68k.so", "-o", "m68k.out"]);
    sh4_library(&case);
    let main = sh4_main(&case, Some(R_SH_PLT32), None);
    case.ld(&["-m", "shlelf_linux", &main, "libsh.so", "-o", "sh4.out"]);
    for image in ["m68k.out", "sh4.out"] {
        let row = case.symbol(image, "--dyn-syms", "f").expect("f is imported");
        let value = u64::from_str_radix(&row[1], 16).unwrap();
        assert_ne!(value, 0, "{image}: GNU ld gives the PLT-called import its PLT address: {row:?}");
    }
}

/// Severity: wrong-output (run-time binding).
///
/// Incomplete repair of A34-ARCHDYN-09 (commit 48535e3fac, "Finish GNU
/// layout and weak-symbol audit regressions", which explicitly excludes
/// `Arch::Sh4` from `direct_zero` in `bald-layout-dyn-inputs` `collect`):
/// GNU ld 2.42 and 2.44 resolve an undefined weak symbol named by a data
/// word of a non-PIE SH-4 executable to 0 at link time — no dynamic
/// relocation and no `.dynsym` entry — as on ARM, s390x, m68k and the
/// other targets the repair covers. bald writes `R_SH_DIR32 w` and lists
/// `w` in `.dynsym`, so a library loaded later that defines `w` changes
/// the word. Repro: `m.o` `.weak w; .data; .long w` + any library, `ld -m
/// shlelf_linux m.o libsh.so`.
#[test]
fn sh4_executable_undefined_weak_words_resolve_to_zero() {
    if !tools() {
        return;
    }
    let case = Case::new();
    sh4_library(&case);
    let main = sh4_main(&case, None, Some(("w", WEAK_NOTYPE, R_SH_DIR32)));
    case.ld(&["-m", "shlelf_linux", &main, "libsh.so", "-o", "out"]);
    let relocs = case.dynamic_relocations("out");
    assert!(!relocs.iter().any(|(_, name)| name == "w"), "GNU ld: no dynamic relocation against w: {relocs:?}");
    assert!(case.symbol("out", "--dyn-syms", "w").is_none(), "GNU ld: w is not a dynamic import");
}

/// Severity: wrong-output (low; `.symtab` disagrees with `.dynsym`).
///
/// Incomplete repair of A34-ELFDYN-07 (commit 420ece43ab, the
/// `dynsym_undef_overrides` patch in `bald-output-dyn-symbols`): when a
/// regular definition of size 0 (or a weak one) overrides a shared
/// library's earlier definition, GNU ld 2.42/2.44 keep the library's
/// `st_size` (and, for a weak definition, its type) on the merged symbol,
/// so `.symtab` and `.dynsym` both say `8 OBJECT`. The repair rewrites only
/// the `.dynsym` entry; `.symtab` still has the object's `0 FUNC`. Repro:
/// `libdb.so` defines `b` (`OBJECT`, size 8); `rw.o` `.weak b; .type
/// b,@function; .size b,0`; `ld -shared libdb.so rw.o`: GNU `.symtab` `b`
/// `8 OBJECT WEAK`, bald `0 FUNC WEAK` (`.dynsym` matches GNU). Same for an
/// executable with `-E` and `-pie -E`, and the size alone for a global `b`.
#[test]
fn symtab_keeps_the_overridden_library_type_and_size_like_dynsym() {
    if !tools() {
        return;
    }
    let case = Case::new();
    case.asm("x86_64-linux-gnu", "db", ".globl b\n.type b,@object\n.size b,8\n.data\nb: .quad 1\n");
    case.ld(&["-shared", "db.o", "-soname", "libdb.so", "-o", "libdb.so"]);
    case.asm("x86_64-linux-gnu", "rw", ".weak b\n.type b,@function\n.size b,0\n.text\nb: ret\n");
    case.ld(&["-shared", "libdb.so", "rw.o", "-o", "w.so"]);
    let fields = |table: &str| case.symbol("w.so", table, "b").map(|f| (f[2].clone(), f[3].clone(), f[4].clone()));
    let expected = Some(("8".to_owned(), "OBJECT".to_owned(), "WEAK".to_owned()));
    assert_eq!(fields("--dyn-syms"), expected, "the repaired .dynsym entry");
    assert_eq!(fields("-s"), expected, "GNU ld's .symtab carries the same merged type and size");
}

/// Severity: rejection (valid command line refused).
///
/// Over-reach of commit edfa77649f ("Fix ld.lld --oformat name acceptance
/// (any elf* prefix, refuse default)"): LLD 23 reads only the last
/// `--oformat` (`args.getLastArgValue(OPT_oformat, "elf")`), so
/// `--oformat=default --oformat=elf` links. The repair validates every
/// occurrence as it is parsed and now refuses the earlier `default`
/// (which it used to accept), "unknown --oformat value: default". GNU ld
/// likewise only opens the last `--oformat` target (`--oformat=bogus
/// --oformat=elf64-x86-64` links with GNU ld 2.42; bald's GNU mode refuses
/// `bogus`). Offending code: `crates/bald-args-parse-c/src/optimization.rs`
/// `handle` (`--oformat` arms call `oformat`/`check_oformat` per occurrence).
#[test]
fn only_the_last_oformat_is_checked() {
    if !tools() {
        return;
    }
    let case = Case::new();
    let obj = case.asm("x86_64-linux-gnu", "a", ".globl _start\n_start: ret\n");
    let out = case.run("ld.lld", &[&obj, "--oformat=default", "--oformat=elf", "-o", "lld.out"]);
    assert!(out.status.success(), "LLD 23 checks only the last --oformat: {}", String::from_utf8_lossy(&out.stderr));
    let out = case.run("ld", &[&obj, "--oformat=bogus", "--oformat=elf64-x86-64", "-o", "gnu.out"]);
    assert!(out.status.success(), "GNU ld uses only the last --oformat: {}", String::from_utf8_lossy(&out.stderr));
}

/// Severity: wrong-output (missing dynamic symbol; run-time interposition
/// lost).
///
/// Regression from commit 48535e3fac (the A34-ARCHDYN-09 repair): GNU ld
/// 2.42/2.44 settle an x86-64 PIE's data-only undefined weak word to 0 but
/// still list the name in `.dynsym` under `-z dynamic-undefined-weak`
/// (the explicit publication request). Commit 2e9d84bbf6 made
/// `weak::direct_zero` return `pie && dynamic_weak` for exactly that, and
/// `crates/bald/tests/audit31_weak.rs::gnu_pie_dynamic_undefined_weak_still_settles_data_only_references_to_zero`
/// checks it; 48535e3fac replaced the value with `false` (and passes
/// `x86 && dynamic_undefined_weak`, which is then unused), so `w` vanishes
/// from `.dynsym` and that older test fails too. Repro: `.weak w; .data;
/// .quad w`, `ld -pie -z dynamic-undefined-weak m.o l.so`: GNU `.dynsym`
/// has `w`, bald does not. Offending code:
/// `crates/bald-layout-dyn-inputs/src/weak.rs` `direct_zero`.
#[test]
fn gnu_pie_dynamic_undefined_weak_still_publishes_data_only_weak_names() {
    if !tools() {
        return;
    }
    let case = Case::new();
    case.asm("x86_64-linux-gnu", "l", ".globl dummy\ndummy:\n ret\n");
    case.ld(&["-shared", "-soname", "libl.so", "l.o", "-o", "libl.so"]);
    case.asm("x86_64-linux-gnu", "m", ".weak w\n.text\n.globl _start\n_start:\n ret\n.data\n.quad w\n");
    case.ld(&["-pie", "-z", "dynamic-undefined-weak", "m.o", "libl.so", "-o", "out"]);
    assert!(case.symbol("out", "--dyn-syms", "w").is_some(), "GNU ld publishes w under -z dynamic-undefined-weak");
    assert!(case.dynamic_relocations("out").iter().all(|(_, name)| name != "w"), "the word itself is settled to 0");
}

/// Severity: wrong-output (spurious export and version definition).
///
/// Over-reach of commit 2701b09fde (the A34-VERSIONS-05 repair): GNU ld
/// keeps an explicitly versioned *override of a shared library's* `dat@V1`
/// exported under `-E` despite `V1 { local: *; }`, but an explicitly
/// versioned definition that overrides nothing is still hidden by the
/// script's `local: *` (anonymous or named node). The repair dropped the
/// `shared &&` from `!lld_exports && symver.is_some() && shared &&
/// export_dynamic => ExportVersion::Base` in `bald-layout-dyn-scan`
/// `scan_prepare`, so every `.symver` definition in a `-pie -E` executable
/// is exported: `foo@V0` appears in `.dynsym` with a `V0` verdef.
/// `crates/bald/tests/elf_dynamic_round2.rs::gnu_anonymous_script_hides_explicit_executable_versions`
/// (which passed before) now fails. Repro: `.globl _start,old,bar;
/// .symver old,foo@V0`, `{ global: bar; local: *; };`, `ld -pie -E
/// --version-script=v a.o`: GNU 2.42/2.44 `.dynsym` = `bar`; bald `bar
/// foo@V0`. Same with `V1 { global: bar; local: *; };` and `.symver
/// old,foo@V1`.
#[test]
fn export_dynamic_still_hides_versioned_definitions_that_override_nothing() {
    if !tools() {
        return;
    }
    let case = Case::new();
    let obj = case.asm(
        "x86_64-linux-gnu",
        "a",
        ".text\n.globl _start,old,bar\n_start: ret\nold: ret\nbar: ret\n.symver old,foo@V0\n",
    );
    std::fs::write(case.path("anon.ver"), "{ global: bar; local: *; };\n").unwrap();
    std::fs::write(case.path("named.ver"), "V0 { global: bar; local: *; };\n").unwrap();
    for script in ["anon.ver", "named.ver"] {
        let out = format!("{script}.out");
        case.ld(&["-pie", "-E", &format!("--version-script={script}"), &obj, "-o", &out]);
        let exported = case.readelf(&["--dyn-syms", "-W"], &out);
        assert!(exported.contains(" bar"), "{script}: bar is exported:\n{exported}");
        assert!(!exported.contains(" foo@"), "{script}: GNU ld hides foo@V0 (local: *):\n{exported}");
    }
}

/// Link `main.o common.o lib.a` with `gcc -flto -B<dir>/<tag>/` (an `ld`
/// symlink to `linker`) and return the program's output.
fn gcc_lto_run(case: &Case, linker: &std::path::Path, tag: &str) -> Option<String> {
    let bin = case.path(tag);
    std::fs::create_dir_all(&bin).unwrap();
    let ld = bin.join("ld");
    if !ld.exists() {
        std::os::unix::fs::symlink(linker, &ld).unwrap();
    }
    let exe = format!("{tag}.out");
    let out = Command::new("gcc")
        .arg(format!("-B{}/", bin.display()))
        .args(["-flto", "main.o", "common.o", "lib.a", "-o", &exe])
        .current_dir(&case.dir)
        .env("BALD_CACHE", "0")
        .output()
        .ok()?;
    assert!(out.status.success(), "{tag} link: {}", String::from_utf8_lossy(&out.stderr));
    let run = Command::new(case.path(&exe)).output().unwrap();
    Some(String::from_utf8_lossy(&run.stdout).into_owned())
}

/// Severity: wrong-output (runtime: a constructor and a definition the
/// program uses are dropped).
///
/// Regression from commit fe6efce153 ("Keep weak and COMMON GCC IR
/// archive probes lazy", the A34-LTO-01 repair), which reverted the GNU
/// `PLUGIN_IR_DEFINITION` COMMON upgrade that commit 3388ca2ce9 ("Restore
/// GCC IR COMMON upgrades ...") had restored four hours earlier. When GNU
/// ld 2.44 probes a GCC IR archive member for a COMMON upgrade,
/// liblto_plugin claims the member and it is compiled into the LTO output
/// even though its weak or COMMON definition of the probed name does not
/// replace the native COMMON: its constructor runs and its other
/// definitions answer the program's references. Repro (C, gcc 13 +
/// liblto_plugin): `main.o` `extern int d0[]; int u3(void)
/// __attribute__((weak)); main: printf("%d %d", d0[0], u3 ? u3() : -1)`,
/// `common.o` `-fcommon int d0[6];`, `lib.a` = `gcc -flto` `member.o` with
/// `__attribute__((weak)) int d0[5] = {9};` (or `__attribute__((common))
/// int d0[5];`), `int u3(void){return 3;}` and a constructor printing
/// `ctor member`; `gcc -flto main.o common.o lib.a`: GNU ld 2.44
/// (`/opt/bald-test/binutils-2.44/bin/ld`) prints `ctor member` / `0 3`;
/// bald prints `0 -1`. fe6efce153 also rewrote
/// `audit29_common::gnu_gcc_ir_common_or_weak_probe_does_not_extract_the_member`
/// and `gnu_lto_common` to expect `0 -1`, but the former's own GNU ld 2.44
/// reference assertion fails ("ctor member\n0 3\n"). A34-LTO-01's case
/// (the member's strong `s0` must not override the object's weak `s0`) is
/// about symbol precedence, not about dropping the member's code. (The
/// LLVMgold counterpart,
/// `audit14_gnuresolve::bitcode_weak_member_extracts_for_a_common_in_gnu_mode`,
/// was already failing before either commit.) Offending code:
/// `crates/bald-resolve-lazy-table/src/lib.rs` `build_table` (`real` no
/// longer set for GNU-order `PLUGIN_IR_DEFINITION`),
/// `crates/bald-resolve-extract-chosen/src/lib.rs`,
/// `crates/bald-resolve-extract-seeds/src/lib.rs` `settle_late_commons`.
#[test]
fn gnu_probed_gcc_ir_member_still_contributes_its_code() {
    let case = Case::new();
    let gcc = |args: &[&str], name: &str, source: &str| {
        std::fs::write(case.path(&format!("{name}.c")), source).unwrap();
        Command::new("gcc")
            .args(args)
            .args(["-c", &format!("{name}.c"), "-o", &format!("{name}.o")])
            .current_dir(&case.dir)
            .output()
            .is_ok_and(|o| o.status.success())
    };
    let main = "#include <stdio.h>\nextern int d0[];\nint u3(void) __attribute__((weak));\n\
                int main(void) { printf(\"%d %d\\n\", d0[0], u3 ? u3() : -1); return 0; }\n";
    if !gcc(&[], "main", main) || !gcc(&["-fcommon"], "common", "int d0[6];\n") {
        return;
    }
    let reference = std::path::PathBuf::from("/opt/bald-test/binutils-2.44/bin/ld");
    for decl in ["__attribute__((weak)) int d0[5] = {9};", "__attribute__((common)) int d0[5];"] {
        let member = format!(
            "#include <stdio.h>\n{decl}\nint u3(void) {{ return 3; }}\n\
             __attribute__((constructor)) static void c(void) {{ puts(\"ctor member\"); }}\n"
        );
        if !gcc(&["-flto"], "member", &member) {
            return;
        }
        let _ = std::fs::remove_file(case.path("lib.a"));
        let ar = Command::new("ar").args(["rcs", "lib.a", "member.o"]).current_dir(&case.dir).status().unwrap();
        assert!(ar.success());
        if reference.is_file() {
            assert_eq!(gcc_lto_run(&case, &reference, "ref").as_deref(), Some("ctor member\n0 3\n"), "GNU ld 2.44");
        }
        let bald = gcc_lto_run(&case, &bald_executable(), "bald");
        assert_eq!(bald.as_deref(), Some("ctor member\n0 3\n"), "{decl}: GNU ld 2.44 compiles the probed member");
    }
}

/// Severity: wrong-output (low).
///
/// Incomplete repair of A34-GNUDEFAULT-13 (commit 48535e3fac): GNU ld
/// (2.42 and 2.44, every emulation) sends every NOBITS orphan after `.bss`
/// and inserts orphans for the same anchor in input order, so a read-only
/// NOBITS orphan read before a writable one stays ahead of it. The repair
/// ranks read-only NOBITS orphans after `.bss` but adds one to their tie
/// rank (`abi_tie_rank(..) + u8::from(!lld && rank == 40 && .. SHF_WRITE ==
/// 0)`), so they always follow the writable ones. Repro: `.bss`, then
/// `.robss` (`"a"`, `@nobits`), then `.rwbss` (`"aw"`, `@nobits`); `ld
/// a.o`: GNU `.bss .robss .rwbss`, bald `.bss .rwbss .robss`. Offending
/// code: `crates/bald-layout-builtin-order/src/lib.rs` `key`.
#[test]
fn nobits_orphans_after_bss_keep_their_input_order() {
    if !tools() {
        return;
    }
    let case = Case::new();
    let obj = case.asm(
        "x86_64-linux-gnu",
        "a",
        ".text\n.globl _start\n_start: nop\n.bss\n.zero 8\n.section .robss,\"a\",@nobits\n.zero 4\n\
         .section .rwbss,\"aw\",@nobits\n.zero 4\n",
    );
    case.ld(&[&obj, "-o", "out"]);
    let order: Vec<String> =
        case.section_aligns("out").into_iter().map(|(name, _)| name).filter(|name| name.contains("bss")).collect();
    assert_eq!(order, [".bss", ".robss", ".rwbss"], "GNU ld keeps NOBITS orphans in input order after .bss");
}

/// Assemble `source` with the host GNU `as` (`extra` flags) into `name`.o:
/// GAS, unlike LLVM MC, names `_GLOBAL_OFFSET_TABLE_` in objects with TLS
/// instructions.
fn gas(case: &Case, extra: &[&str], name: &str, source: &str) -> Option<String> {
    std::fs::write(case.path(&format!("{name}.s")), source).unwrap();
    let obj = format!("{name}.o");
    let out =
        Command::new("as").args(extra).arg(format!("{name}.s")).arg("-o").arg(&obj).current_dir(&case.dir).output();
    out.is_ok_and(|o| o.status.success()).then_some(obj)
}

/// Severity: wrong-output (low).
///
/// Incomplete repair of A34-SCRIPTLAYOUT-04 (commit 778d6c1439, "omit
/// unused TLS-only GOT output", `tls_only_empty_got` in
/// `bald-layout-dyn-got`): GNU ld 2.42/2.44 create no GOT for a static
/// executable whose only GOT-flavoured input is the `_GLOBAL_OFFSET_TABLE_`
/// symbol GAS names beside TLS instructions, on i386 as on x86-64. The
/// repair returns early unless the target is `(Arch::X86_64, static)`, so
/// GNU-mode i386 still emits a `.got.plt` (4 bytes) and
/// `_GLOBAL_OFFSET_TABLE_`. Repro: `as --32` of `_start: movl %gs:x@ntpoff,
/// %eax` + `.tbss`; `ld -m elf_i386 -static a.o`: GNU no `.got*`, bald
/// `.got.plt`. (`x@indntpoff` IE likewise.)
#[test]
fn gnu_i386_static_tls_only_link_has_no_got() {
    if !tools() {
        return;
    }
    let case = Case::new();
    let source = ".text\n.globl _start\n_start: movl %gs:x@ntpoff, %eax\n\
                  .section .tbss,\"awT\",@nobits\nx: .zero 4\n.data\n.byte 1\n";
    let Some(obj) = gas(&case, &["--32"], "le", source) else {
        return;
    };
    case.ld(&["-m", "elf_i386", "-static", &obj, "-o", "out"]);
    let sections: Vec<String> = case.section_aligns("out").into_iter().map(|(name, _)| name).collect();
    assert!(!sections.iter().any(|name| name.starts_with(".got")), "GNU ld makes no GOT: {sections:?}");
}

/// Severity: wrong-output (low; layout and `_GLOBAL_OFFSET_TABLE_`).
///
/// Over-reach of commit 778d6c1439 into ld.lld mode: LLD 23 treats a
/// referenced `_GLOBAL_OFFSET_TABLE_` as a relocation against `.got.plt`
/// (`Writer::finalizeSections`: `in.gotPlt->hasGotPltOffRel = true` when
/// `ElfSym::globalOffsetTable` is defined), so a static x86-64 link of a
/// GAS object with TLS instructions, which names the symbol, gets an
/// 8-byte `.got.plt` and a defined `_GLOBAL_OFFSET_TABLE_`.
/// `tls_only_empty_got` ignores the personality and drops the GOT, so
/// bald's ld.lld mode emits neither. (An LLVM MC object, which does not
/// name the symbol, has no GOT in either linker; that is the case
/// A34-SCRIPTLAYOUT-04 tested.) Repro: `as` of `_start: movq %fs:x@tpoff,
/// %rax` + `.tbss`; `ld.lld -static a.o`: LLD 23 `.got.plt` 8 bytes, bald
/// none.
#[test]
fn lld_static_tls_link_keeps_got_plt_for_a_named_global_offset_table() {
    if !tools() {
        return;
    }
    let case = Case::new();
    let source = ".text\n.globl _start\n_start: movq %fs:x@tpoff, %rax\n\
                  .section .tbss,\"awT\",@nobits\nx: .zero 4\n.data\n.byte 1\n";
    let Some(obj) = gas(&case, &[], "le", source) else {
        return;
    };
    let out = case.run("ld.lld", &["-static", &obj, "-o", "out"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let sections: Vec<String> = case.section_aligns("out").into_iter().map(|(name, _)| name).collect();
    assert!(sections.iter().any(|name| name == ".got.plt"), "LLD 23 keeps .got.plt: {sections:?}");
    assert!(case.symbol("out", "-s", "_GLOBAL_OFFSET_TABLE_").is_some(), "LLD 23 defines _GLOBAL_OFFSET_TABLE_");
}

/// Severity: wrong-output (reference bound to the wrong definition).
///
/// Over-reach of commit 2701b09fde (the A34-VERSIONS-08 repair, which
/// removed the "a regular unversioned definition cannot answer a pinned GNU
/// version request" check from `fold_versions` in `bald-resolve-symver`).
/// GNU ld lets a `foo@V1` reference follow the output's plain `foo` over a
/// library's default `foo@@V1` only when `foo` is unversioned; when the
/// output's version script assigns `foo` (here the anonymous `{ global:
/// foo; ... }`, i.e. the base version) the reference still binds to the
/// library: GNU ld 2.42/2.44 import `foo@V1` (`JUMP_SLOT foo@V1`). bald
/// now calls the executable's own `foo`.
/// `crates/bald/tests/audit25_native.rs::gnu_pinned_reference_beside_an_own_definition_binds_the_library_version`
/// (its GNU ld 2.44 reference check passes) fails again. Repro: `l.so`
/// exports `foo@@V1`; `m.o` `_start: call foo@PLT; foo: ret; call q@PLT;
/// .symver q,foo@V1`; `ld m.o l.so --version-script=a.map` with `{ global:
/// foo; _start; local: *; };`. Same with `-pie`.
#[test]
fn gnu_pinned_reference_beside_a_script_versioned_definition_binds_the_library() {
    if !tools() {
        return;
    }
    let case = Case::new();
    case.asm("x86_64-linux-gnu", "l", ".text\n.globl foo\nfoo:\n ret\n");
    std::fs::write(case.path("l.map"), "V1 { global: foo; };\n").unwrap();
    case.ld(&["-shared", "l.o", "-soname", "l.so", "--version-script=l.map", "-o", "l.so"]);
    case.asm(
        "x86_64-linux-gnu",
        "m",
        ".text\n.globl _start\n_start:\n call foo@PLT\n.globl foo\nfoo:\n ret\n.globl q\n.symver q,foo@V1\n call q@PLT\n",
    );
    std::fs::write(case.path("a.map"), "{ global: foo; _start; local: *; };\n").unwrap();
    case.ld(&["m.o", "l.so", "--version-script=a.map", "-o", "out"]);
    let imported = case.dynamic_relocations("out");
    assert!(
        imported.iter().any(|(_, name)| name == "foo@V1"),
        "GNU ld imports foo@V1 from l.so: {imported:?}\n{}",
        case.readelf(&["--dyn-syms", "-W"], "out")
    );
}

/// Severity: wrong-output (writable CRT tables and extra sections relative
/// to GNU ld 2.44).
///
/// Regression from commit d02a51250f ("Use GNU PE built-in section order
/// and writable CRT tables", the A34-PE-05 repair). binutils 2.44's
/// `ld/scripttempl/pep.sc` (and `pe.sc`) build `.ctors`/`.dtors` (with
/// `___CTOR_LIST__`) and the whole `.CRT$X*` family (with the
/// `___crt_x?_start__` markers) inside the read-only `.rdata` output
/// section after `.rdata_runtime_pseudo_reloc`; 2.42 and earlier had a
/// separate writable `.CRT`. A34-PE-05 was filed against the host's MinGW
/// binutils 2.41.90, and its repair stopped merging `.CRT` into `.rdata`
/// and made it writable, so the 2.44 behaviour bald's GNU PE personality
/// reports (`MajorLinkerVersion` 2.44) and that
/// `crates/bald/tests/audit3_pe.rs::gnu_pe_default_script_places_crt_and_ctor_tables_in_rdata`
/// checks is lost (that test now fails: sections `.text .data .rdata .CRT
/// .reloc`). Repro: an x86-64 COFF object with `.CRT$XCU` and `.ctors`
/// words; `ld -m i386pep -e entry a.o`. Offending code:
/// `crates/bald-pe-write-link/src/lib.rs` `link_output` (`.CRT` dropped
/// from the GNU default-layout `deferred_merges`, `.CRT` made `0xc0000040`)
/// and `bald-pe-write-prepare` `order_gnu_sections`.
#[test]
fn gnu_pe_crt_tables_stay_in_rdata_as_in_binutils_2_44() {
    if !tools() || !have("llvm-readobj") {
        return;
    }
    let case = Case::new();
    let obj = case.asm(
        "x86_64-w64-windows-gnu",
        "crt",
        ".text\n.globl entry\nentry:\n movl $42, %eax\n retq\ninit:\n retq\n\
         .section .CRT$XCU,\"dr\"\n.quad init\n.section .ctors,\"dw\"\n.quad init\n.data\n.globl v\nv:\n .long 1\n",
    );
    case.ld(&["-m", "i386pep", "-e", "entry", &obj, "-o", "crt.exe"]);
    let out = Command::new("llvm-readobj").arg("--sections").arg(case.path("crt.exe")).output().unwrap();
    let names: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| line.trim().strip_prefix("Name: "))
        .map(|name| name.split(' ').next().unwrap().to_owned())
        .collect();
    assert!(!names.iter().any(|name| name == ".CRT"), "binutils 2.44 builds .CRT inside .rdata: {names:?}");
}

/// Severity: wrong-output (script symbol value).
///
/// Regression introduced on main after bfe02468b3 (2026-11-08 18:09 UTC,
/// whose full suite rerun, `431a45deb:scripts/results/full-validation-rerun-2026-11-08`,
/// lists no failure of
/// `crates/bald/tests/elf_gnu_open.rs::defined_reads_definitions_preceding_script_overrides`,
/// which now fails) by one of the DEFINED-observation repairs since then:
/// f2238889ba (`bald-layout-script-state` `defined`), 420ece43ab and
/// 2701b09fde (`bald-elf-provide-facts/src/defined.rs` `record`). GNU ld
/// 2.42/2.44 evaluate `DEFINED(common)` for an object's COMMON symbol as
/// true even when a later script statement assigns the name (`p =
/// DEFINED(common); common = 1;` gives `p` = 1), as they do for an
/// ordinary or weak object definition (both still 1 in bald). bald's GNU
/// mode now gives 0 for the COMMON (only when the later assignment
/// exists). Repro: `.comm common,8,8`; script `p = DEFINED(common); common
/// = 1;`; `ld -T s.t a.o`: GNU `p` = 1, bald 0.
#[test]
fn defined_sees_an_object_common_before_a_later_script_assignment() {
    if !tools() {
        return;
    }
    let case = Case::new();
    let obj = case.asm("x86_64-linux-gnu", "c", ".text\n.globl _start\n_start: nop\n.comm common,8,8\n");
    std::fs::write(case.path("s.t"), "p = DEFINED(common); common = 1;\n").unwrap();
    case.ld(&["-T", "s.t", &obj, "-o", "out"]);
    let p = case.symbol("out", "-s", "p").expect("p is defined");
    assert_eq!(u64::from_str_radix(&p[1], 16).unwrap(), 1, "GNU ld: DEFINED(common) is 1: {p:?}");
}

/// Severity: rejection (a link GNU ld accepts fails).
///
/// Incomplete repair of A34-ARCHDYN-10 (commit 48535e3fac, which marks
/// uncopyable imports only for ppc64 in `bald-reloc-scan-ppc64`
/// `record_attributes`): GNU ld's s390x and SPARC64 back ends, like
/// ppc64's, never force a COPY relocation under `-z nocopyreloc`
/// (`elf_s390_adjust_dynamic_symbol` / `_bfd_sparc_elf_adjust_dynamic_symbol`:
/// `if (info->nocopyreloc) { h->non_got_ref = 0; return true; }`) and keep
/// the absolute references as dynamic text relocations: GNU ld 2.44 links
/// `larl %r1, pv` with `R_390_PC32DBL pv` and `sethi %hi(pv)/or %lo(pv)`
/// with `R_SPARC_HI22`/`R_SPARC_LO10` (`DT_TEXTREL`). bald refuses "-z
/// nocopyreloc: input requires a COPY relocation". (i386 already links
/// with `R_386_32`; x86-64, AArch64 and RISC-V refuse in both linkers;
/// m68k and SH-4 make the COPY in both.) Repro: `l.so` defines data `pv`;
/// `m.o` references it absolutely; `ld -z nocopyreloc m.o l.so`.
#[test]
fn gnu_nocopyreloc_keeps_text_relocations_on_s390x_and_sparc64() {
    if !tools() {
        return;
    }
    let case = Case::new();
    for (tag, triple, code) in [
        ("s390x", "s390x-linux-gnu", " larl %r1, pv\n"),
        ("sparc64", "sparcv9-linux-gnu", " sethi %hi(pv), %g1\n or %g1, %lo(pv), %g1\n"),
    ] {
        case.asm(triple, &format!("{tag}-l"), ".data\n.globl pv\n.type pv,@object\n.size pv,4\npv: .long 5\n");
        let lib = format!("lib{tag}.so");
        case.ld(&["-shared", "-soname", &lib, &format!("{tag}-l.o"), "-o", &lib]);
        case.asm(triple, &format!("{tag}-m"), &format!(".text\n.globl _start\n_start:\n{code}"));
        let out = case.run("ld", &["-z", "nocopyreloc", &format!("{tag}-m.o"), &lib, "-o", &format!("{tag}.out")]);
        assert!(
            out.status.success(),
            "{tag}: GNU ld keeps text relocations under -z nocopyreloc: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

/// Severity: accepts-invalid (the code computes the load address plus the
/// absolute value).
///
/// Over-reach of commit 420ece43ab (the A34-ELFDYN-06 repair, which lets
/// GNU-mode i386 `R_386_GOTOFF` bind locally to the output's own
/// definitions in `bald-reloc-scan-i386`): the new arm matches any
/// `Definition::Section` origin, and an object's absolute symbol (`abs1 =
/// 0x5000`, `SHN_ABS`) is one, so `leal abs1@GOTOFF(%ebx)` in a `-pie` or
/// `-shared` link is accepted and resolved relative to the GOT. GNU ld 2.42
/// refuses "relocation R_386_GOTOFF against absolute symbol `abs1' ... is
/// disallowed" and LLD 23 "cannot refer to absolute symbol";
/// `crates/bald/tests/i386.rs::i386_pc_relative_references_to_absolute_symbols_are_refused_in_pic_output`
/// fails at `gotoff -pie`. Repro: `.globl abs1; .hidden abs1; abs1 =
/// 0x5000; leal abs1@GOTOFF(%ebx), %eax`; `ld -m elf_i386 -pie a.o`.
#[test]
fn gnu_i386_gotoff_to_an_absolute_symbol_is_refused_in_pic_output() {
    if !tools() {
        return;
    }
    let case = Case::new();
    let obj = case.asm(
        "i386-linux-gnu",
        "a",
        ".text\n.globl _start\n_start:\n leal abs1@GOTOFF(%ebx), %eax\n ret\n.globl abs1\n.hidden abs1\nabs1 = 0x5000\n",
    );
    for kind in ["-pie", "-shared"] {
        let out = case.run("ld", &["-m", "elf_i386", kind, &obj, "-o", "out"]);
        assert!(!out.status.success(), "{kind}: GNU ld refuses R_386_GOTOFF against an absolute symbol");
    }
}

/// Severity: crash (debug-build assertion; a release build exports by the
/// stale classification).
///
/// Regression on main after bfe02468b3 (2026-11-08 18:09 UTC; the full
/// suite rerun recorded then has no failure of
/// `crates/bald/tests/elf_script_backlog.rs::implicit_version_blocks_merge_with_earlier_versions_and_explicit_scripts_apply_once`,
/// which now fails), not bisected: the version-script commits since are
/// 7a6525f6b6, 29b8ad8da9 (`bald-version-script-lex`), a1693889cd
/// (`bald-version-script`), 420ece43ab and 2701b09fde. With a
/// `--version-script` plus an implicit linker script's `VERSION { ... }`
/// block, `localize_script_records` in
/// `crates/bald-layout-assign-records/src/lib.rs` panics at its
/// `debug_assert_eq!(class, script.classify_global(..))` (`left:
/// Some(Base)`, `right: None`): the parse-time version class of an object
/// symbol disagrees with the merged script's. GNU ld 2.42 links (`.dynsym`
/// `alpha@@BASE beta@@NEXT`). Two `--version-script` options work. Repro:
/// `base.ver` `BASE { global: alpha; };`, `implicit.ld` `VERSION { NEXT {
/// global: beta; local: *; } BASE; }`; `ld -shared --version-script
/// base.ver implicit.ld a.o`.
#[test]
fn version_script_beside_an_implicit_script_version_block_links() {
    if !tools() {
        return;
    }
    let case = Case::new();
    let obj =
        case.asm("x86_64-linux-gnu", "a", ".text\n.globl alpha,beta,hidden\nalpha: ret\nbeta: ret\nhidden: ret\n");
    std::fs::write(case.path("base.ver"), "BASE { global: alpha; };\n").unwrap();
    std::fs::write(case.path("implicit.ld"), "VERSION { NEXT { global: beta; local: *; } BASE; }\n").unwrap();
    let out = case.run("ld", &["-shared", "--version-script", "base.ver", "implicit.ld", &obj, "-o", "out.so"]);
    assert!(out.status.success(), "GNU ld links: {}", String::from_utf8_lossy(&out.stderr));
    let exported = case.readelf(&["--dyn-syms", "-W"], "out.so");
    assert!(exported.contains("alpha@@BASE") && exported.contains("beta@@NEXT"), "{exported}");
    assert!(!exported.contains(" hidden"), "implicit VERSION localizes hidden: {exported}");
    let symbols = case.readelf(&["--symbols", "-W"], "out.so");
    let hidden = symbols.lines().find(|line| line.ends_with(" hidden")).unwrap();
    assert!(hidden.contains("LOCAL"), "implicit VERSION localizes .symtab too: {hidden}");
}

/// Severity: crash at run time (an IFUNC resolver reads a GOT slot the
/// loader has not filled yet).
///
/// Regression from commit fdb8d052b8 ("Keep lld insertion ranks only where
/// ifunc order observes them"): in the ld.lld personality, lld's symbol
/// insertion ranks — which order `.dynsym` and, through it, the
/// `R_X86_64_GLOB_DAT` records in `.rela.dyn` — are now computed only when
/// an input *defines* an ifunc. A shared library that *imports* an ifunc
/// observes that order too: glibc applies the library's records in order,
/// and the imported resolver (in another library) calls back into this
/// one, which reads its own GOT. LLD 23 inserts `cb sel api gif` and
/// writes `GLOB_DAT sel` before `GLOB_DAT gif`; bald now writes `gif`
/// first, so the resolver's `cb()` reads `sel` through an unrelocated slot
/// and the program segfaults.
/// `crates/bald/tests/ifunc_order.rs::sysv_imported_ifunc_observes_initialized_export`
/// (which passed at bfe02468b3) now fails the same way. Repro (clang
/// -fPIC): `libb.so` = `int cb(void); ... int gif(void)
/// __attribute__((ifunc("r")));` whose resolver calls `cb`; `liba.so` =
/// `int sel=1; int cb(void){return sel;} int gif(void); int api(void){int
/// (*volatile p)(void)=gif; return p()*10+cb();}` linked `ld.lld -shared
/// --hash-style=sysv consumer.o libb.so`. Offending code:
/// `crates/bald-elf-prepare/src/lib.rs` (`ranks_observable`).
#[test]
fn lld_imported_ifunc_keeps_lld_dynamic_relocation_order() {
    if !tools() || !have("clang") {
        return;
    }
    let case = Case::new();
    let cc = |name: &str, source: &str| {
        std::fs::write(case.path(&format!("{name}.c")), source).unwrap();
        let out = Command::new("clang")
            .args(["-target", "x86_64-linux-gnu", "-fPIC", "-O0", "-c", &format!("{name}.c"), "-o"])
            .arg(format!("{name}.o"))
            .current_dir(&case.dir)
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    };
    cc(
        "provider",
        "int cb(void); static int one(void){return 1;} static int two(void){return 2;} \
         static void *r(void){return cb()==1?one:two;} int gif(void) __attribute__((ifunc(\"r\")));",
    );
    cc(
        "consumer",
        "int sel=1; int cb(void){return sel;} int gif(void); int api(void){int (*volatile p)(void)=gif;return p()*10+cb();}",
    );
    for args in [
        &["-shared", "--hash-style=sysv", "-o", "libb.so", "provider.o"][..],
        &["-shared", "--hash-style=sysv", "-o", "liba.so", "consumer.o", "libb.so"],
    ] {
        let out = case.run("ld.lld", args);
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    }
    let order: Vec<String> = case.dynamic_relocations("liba.so").into_iter().map(|(_, name)| name).collect();
    let at = |name: &str| order.iter().position(|n| n == name).unwrap_or_else(|| panic!("no {name}: {order:?}"));
    assert!(at("sel") < at("gif"), "LLD 23 relocates sel before the imported ifunc gif: {order:?}");
}
