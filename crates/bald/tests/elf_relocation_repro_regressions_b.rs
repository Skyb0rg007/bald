#![cfg(target_os = "linux")]
//! Regression tests for relocation bugs a differential grid found on m68k,
//! s390x, SH-4 and SPARC64 (GNU ld 2.44 and LLD 23 as references). Each
//! links small objects with bald in its GNU personality (`ld`, the tests'
//! default) and, where the rule differs, as `ld.lld`, and checks link-time
//! facts: refusals, dynamic records, dynamic symbols and written fields.
//! Objects come from clang's assemblers; what those cannot spell (m68k TLS
//! words, SPARC register reservations) is patched in the object, and SH-4
//! objects, which LLVM cannot assemble, are written directly.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_base::elf_tools::{available, clang_object, read_at_va, readelf_stdout, sym_addr};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn ready() -> bool {
    if available("clang") && available("llvm-nm") {
        true
    } else {
        eprintln!("skipping: clang and llvm-nm required for cross ELF relocation tests");
        false
    }
}

/// bald as `ld` (GNU personality) or, through a symlink, as `ld.lld`.
fn link_as(t: &TestDir, lld: bool, image: &Path, objects: &[&Path], flags: &[&str]) -> Output {
    let program = if lld {
        let program = t.path("ld.lld");
        if !program.exists() {
            std::os::unix::fs::symlink(bald_executable(), &program).unwrap();
        }
        program
    } else {
        bald_executable()
    };
    Command::new(program)
        .env("BALD_CACHE", "off")
        .args(["--no-fork", "--threads=1"])
        .args(flags)
        .args(objects)
        .arg("-o")
        .arg(image)
        .output()
        .unwrap()
}

fn success(out: Output) {
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}

fn refused(out: Output, what: &str) {
    let error = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success() && error.contains(what), "expected a refusal naming {what:?}: {error}");
}

fn object(t: &TestDir, target: &str, name: &str, source: &str) -> PathBuf {
    // clang's SPARC assembler turns %hi/%lo into GOT pieces when PIC.
    clang_object(&t.path(name), source, &["-target", target, "-fno-pic"])
}

/// The dynamic relocations of `image` whose line mentions `what`.
fn records(image: &Path, what: &str) -> Vec<String> {
    readelf_stdout(&["-rW"], image).lines().filter(|line| line.contains(what)).map(str::to_owned).collect()
}

/// Whether `image` has a dynamic record of type `kind` against `symbol`.
fn has_record(image: &Path, kind: &str, symbol: &str) -> bool {
    readelf_stdout(&["-rW"], image).lines().any(|line| {
        let fields: Vec<_> = line.split_whitespace().collect();
        fields.get(2) == Some(&kind) && fields.get(4) == Some(&symbol)
    })
}

/// The `st_value` of `name` in `image`'s `.dynsym`.
fn dynamic_value(image: &Path, name: &str) -> u64 {
    readelf_stdout(&["--dyn-syms", "-W"], image)
        .lines()
        .find(|line| line.split_whitespace().last() == Some(name))
        .and_then(|line| u64::from_str_radix(line.split_whitespace().nth(1)?, 16).ok())
        .unwrap_or_else(|| panic!("no dynamic symbol {name} in {}", image.display()))
}

fn be64_at(image: &Path, address: u64) -> u64 {
    u64::from_be_bytes(read_at_va(image, address, 8).try_into().unwrap())
}

/// The address of `image`'s section `name`.
fn section_address(image: &Path, name: &str) -> u64 {
    readelf_stdout(&["-SW"], image)
        .lines()
        .find_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            let at = fields.iter().position(|field| *field == name)?;
            u64::from_str_radix(fields.get(at + 2)?, 16).ok()
        })
        .unwrap_or_else(|| panic!("no section {name} in {}", image.display()))
}

/// A shared library for `target` (`-m emulation`) exporting data `d`, so a
/// PIE that links it is dynamic.
fn data_library(t: &TestDir, target: &str, emulation: &[&str]) -> PathBuf {
    let lib = object(t, target, "lib.s", ".data\n.globl d\n.type d,@object\n.size d,4\nd: .long 1\n");
    let library = t.path("libd.so");
    let mut flags = emulation.to_vec();
    flags.extend(["-shared", "-soname", "libd.so"]);
    success(link_as(t, false, &library, &[&lib], &flags));
    library
}

// Byte-level edits of objects clang assembles.

fn be16(bytes: &[u8], at: usize) -> usize {
    usize::from(u16::from_be_bytes(bytes[at..at + 2].try_into().unwrap()))
}
fn be32(bytes: &[u8], at: usize) -> usize {
    u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap()) as usize
}
fn be64(bytes: &[u8], at: usize) -> usize {
    u64::from_be_bytes(bytes[at..at + 8].try_into().unwrap()) as usize
}

/// Retype every `from` relocation of a big-endian ELF32 RELA object.
fn retype_elf32_be(object: &Path, from: u8, to: u8) {
    let mut bytes = std::fs::read(object).unwrap();
    let (shoff, shentsize, shnum) = (be32(&bytes, 0x20), be16(&bytes, 0x2e), be16(&bytes, 0x30));
    let mut changed = 0;
    for index in 0..shnum {
        let header = shoff + index * shentsize;
        if be32(&bytes, header + 4) != 4 {
            continue;
        }
        let (offset, size) = (be32(&bytes, header + 0x10), be32(&bytes, header + 0x14));
        for entry in (offset..offset + size).step_by(12) {
            if bytes[entry + 7] == from {
                bytes[entry + 7] = to;
                changed += 1;
            }
        }
    }
    assert!(changed > 0, "no relocation of type {from} in {}", object.display());
    std::fs::write(object, bytes).unwrap();
}

/// Turn the undefined global `name` of a big-endian ELF64 object into the
/// SPARC register reservation (`STT_REGISTER`) for `%g<register>`, as GNU
/// as writes `.register`; a `#scratch` one has no name.
fn make_register_symbol(object: &Path, name: &str, register: u64, nameless: bool) {
    let mut bytes = std::fs::read(object).unwrap();
    let (shoff, shentsize, shnum) = (be64(&bytes, 0x28), be16(&bytes, 0x3a), be16(&bytes, 0x3c));
    let header = |index: usize| shoff + index * shentsize;
    let symtab = (0..shnum).map(header).find(|&at| be32(&bytes, at + 4) == 2).expect("no .symtab");
    let strtab = header(be32(&bytes, symtab + 0x28));
    let (strings, offset, size) =
        (be64(&bytes, strtab + 0x18), be64(&bytes, symtab + 0x18), be64(&bytes, symtab + 0x20));
    let entry = (offset..offset + size)
        .step_by(24)
        .find(|&entry| {
            let start = strings + be32(&bytes, entry);
            bytes[start..].split(|byte| *byte == 0).next() == Some(name.as_bytes())
        })
        .unwrap_or_else(|| panic!("no symbol {name} in {}", object.display()));
    assert_eq!(be16(&bytes, entry + 6), 0, "{name} must be undefined");
    if nameless {
        bytes[entry..entry + 4].fill(0);
    }
    bytes[entry + 4] = (1 << 4) | 13; // STB_GLOBAL, STT_SPARC_REGISTER
    bytes[entry + 8..entry + 16].copy_from_slice(&register.to_be_bytes());
    std::fs::write(object, bytes).unwrap();
}

// SH-4 objects (LLVM has no SH assembler).

const SHT_PROGBITS: u32 = 1;
const SHF_WA: u32 = 0x3;
const SHF_AX: u32 = 0x6;
const SHF_WAT: u32 = 0x403;
const R_SH_REL32: u32 = 2;
const R_SH_TLS_LDO_32: u32 = 146;
/// `rts; nop`.
const SH_RETURN: [u8; 4] = [0x0b, 0x00, 0x09, 0x00];

/// `(name, flags, bytes, relocations as (offset, symbol index from 1, type))`.
type ShSection<'a> = (&'a str, u32, Vec<u8>, Vec<(u32, u32, u32)>);

/// A section header: (name, type, flags, bytes, link, info, entsize).
type ShHeader = (u32, u32, u32, Vec<u8>, u32, u32, u32);

/// A little-endian ELF32 SH-4 relocatable object. Symbols are `(name,
/// st_info, section index from 1 or 0 for undefined, size)`, all global and
/// at offset 0; relocation addends are 0.
fn sh4_object(path: &Path, sections: &[ShSection<'_>], symbols: &[(&str, u8, u16, u32)]) -> PathBuf {
    let mut shstrtab = vec![0u8];
    let mut name = |text: &str| {
        let at = shstrtab.len() as u32;
        shstrtab.extend_from_slice(text.as_bytes());
        shstrtab.push(0);
        at
    };
    let mut headers: Vec<ShHeader> = Vec::new();
    for (section, flags, bytes, _) in sections {
        headers.push((name(section), SHT_PROGBITS, *flags, bytes.clone(), 0, 0, 0));
    }
    let relocated = sections.iter().filter(|section| !section.3.is_empty()).count();
    let symtab = (sections.len() + relocated + 1) as u32;
    for (index, (section, _, _, relocations)) in sections.iter().enumerate() {
        if relocations.is_empty() {
            continue;
        }
        let mut bytes = Vec::new();
        for (offset, symbol, kind) in relocations {
            for word in [*offset, (symbol << 8) | kind, 0] {
                bytes.extend_from_slice(&word.to_le_bytes());
            }
        }
        headers.push((name(&format!(".rela{section}")), 4, 0x40, bytes, symtab, index as u32 + 1, 12));
    }
    let (mut strtab, mut table) = (vec![0u8], vec![0u8; 16]);
    for (symbol, info, shndx, size) in symbols {
        table.extend_from_slice(&(strtab.len() as u32).to_le_bytes());
        strtab.extend_from_slice(symbol.as_bytes());
        strtab.push(0);
        table.extend_from_slice(&0u32.to_le_bytes());
        table.extend_from_slice(&size.to_le_bytes());
        table.extend_from_slice(&[*info, 0]);
        table.extend_from_slice(&shndx.to_le_bytes());
    }
    headers.push((name(".symtab"), 2, 0, table, symtab + 1, 1, 16));
    headers.push((name(".strtab"), 3, 0, strtab, 0, 0, 0));
    let shstrndx = headers.len() as u16 + 1;
    let at = name(".shstrtab");
    headers.push((at, 3, 0, shstrtab, 0, 0, 0));

    let mut out = vec![0u8; 52];
    let mut offsets = Vec::new();
    for header in &headers {
        out.resize(out.len().next_multiple_of(4), 0);
        offsets.push(out.len() as u32);
        out.extend_from_slice(&header.3);
    }
    out.resize(out.len().next_multiple_of(4), 0);
    let shoff = out.len() as u32;
    out.extend_from_slice(&[0; 40]);
    for ((name, kind, flags, bytes, link, info, entsize), offset) in headers.iter().zip(offsets) {
        for word in [*name, *kind, *flags, 0, offset, bytes.len() as u32, *link, *info, 4, *entsize] {
            out.extend_from_slice(&word.to_le_bytes());
        }
    }
    out[..16].copy_from_slice(&[0x7f, b'E', b'L', b'F', 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    let mut header = Vec::new();
    header.extend_from_slice(&1u16.to_le_bytes()); // ET_REL
    header.extend_from_slice(&42u16.to_le_bytes()); // EM_SH
    for word in [1u32, 0, 0, shoff, 9] {
        // version, entry, phoff, shoff, EF_SH4
        header.extend_from_slice(&word.to_le_bytes());
    }
    for half in [52u16, 0, 0, 40, headers.len() as u16 + 1, shstrndx] {
        header.extend_from_slice(&half.to_le_bytes());
    }
    out[16..52].copy_from_slice(&header);
    std::fs::write(path, out).unwrap();
    path.to_path_buf()
}

/// GNU readelf names SH relocation types (llvm-readelf does not).
fn sh4_ready() -> bool {
    if available("readelf") {
        true
    } else {
        eprintln!("skipping: GNU readelf required for SH-4 relocation tests");
        false
    }
}

/// An SH-4 library `libd.so` exporting data `d`.
fn sh4_data_library(t: &TestDir) -> PathBuf {
    let lib = sh4_object(&t.path("lib.o"), &[(".data", SHF_WA, vec![1, 0, 0, 0], vec![])], &[("d", 0x11, 1, 4)]);
    let library = t.path("libd.so");
    success(link_as(t, false, &library, &[&lib], &["-m", "shlelf_linux", "-shared", "-soname", "libd.so"]));
    library
}

/// GNU ld writes a narrow absolute m68k field naming a symbol the loader may
/// bind (an undefined weak one in a PIE, a preemptible absolute one in a
/// shared library) as a symbolic `R_68K_16`/`R_68K_8` the loader fills, so
/// a definition it binds is seen. LLD has no m68k; bald does the same in
/// both personalities.
#[test]
fn m68k_narrow_fields_naming_loader_bound_symbols_get_dynamic_records() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let target = "m68k-linux-gnu";
    let emulation = ["-m", "m68kelf"];
    let library = data_library(&t, target, &emulation);
    let weak = object(&t, target, "weak.s", ".globl _start\n_start: rts\n.data\n.short w\n.byte w\n.weak w\n");
    let field = object(&t, target, "field.s", ".data\n.short abs\n.byte abs\n");
    let absolute = object(&t, target, "abs.s", ".globl abs\nabs = 0x12\n");
    let image = t.path("image");
    for lld in [false, true] {
        for (objects, output, symbol) in
            [(vec![&weak, &library], "-pie", "w"), (vec![&field, &absolute], "-shared", "abs")]
        {
            let objects: Vec<&Path> = objects.iter().map(|path| path.as_path()).collect();
            success(link_as(&t, lld, &image, &objects, &[&emulation[..], &[output]].concat()));
            for kind in ["R_68K_16", "R_68K_8"] {
                assert!(has_record(&image, kind, symbol), "lld={lld} {output}: no {kind} {symbol}");
            }
        }
    }
}

/// GNU ld checks `R_68K_16` and `R_68K_8` as bitfields (-2^n .. 2^n - 1):
/// S+A = -32769 or -129 links and is written truncated. bald accepts the
/// same in both personalities (LLD has no m68k).
#[test]
fn m68k_narrow_absolute_fields_take_gnu_bitfield_range() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let target = "m68k-linux-gnu";
    let fields = object(
        &t,
        target,
        "fields.s",
        ".globl _start\n_start: rts\n.data\n.globl f16,f8\nf16: .short far-32769\nf8: .byte far-129\n",
    );
    let far = object(&t, target, "far.s", ".globl far\nfar = 0\n");
    let image = t.path("image");
    for lld in [false, true] {
        success(link_as(&t, lld, &image, &[&fields, &far], &["-m", "m68kelf", "-static"]));
        assert_eq!(read_at_va(&image, sym_addr(&image, "f16"), 2), [0x7f, 0xff], "lld={lld}");
        assert_eq!(read_at_va(&image, sym_addr(&image, "f8"), 1), [0x7f], "lld={lld}");
    }
}

/// GNU ld 2.44 links an `R_68K_PC32` word naming an undefined weak symbol
/// in a PIE with a dynamic `R_68K_PC32` the loader fills; bald's GNU mode
/// does too. ld.lld mode keeps refusing (LLD's rule elsewhere).
#[test]
fn m68k_gnu_pie_pc32_word_naming_undefined_weak_gets_a_dynamic_record() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let target = "m68k-linux-gnu";
    let library = data_library(&t, target, &["-m", "m68kelf"]);
    let word = object(&t, target, "word.s", ".globl _start\n_start: rts\n.data\nword: .long w - .\n.weak w\n");
    let image = t.path("image");
    let flags = ["-m", "m68kelf", "-pie"];
    success(link_as(&t, false, &image, &[&word, &library], &flags));
    assert!(has_record(&image, "R_68K_PC32", "w"), "{:?}", records(&image, "R_68K"));
    refused(link_as(&t, true, &image, &[&word, &library], &flags), "loader-bound weak symbol");
}

/// A local-dynamic offset (`R_68K_TLS_LDO32`) of a thread-local another
/// module defines has no meaning in an executable: GNU ld 2.44 refuses
/// ("unresolvable R_68K_TLS_LDO32 relocation against symbol `t'"), and so
/// does bald in both personalities.
#[test]
fn m68k_ldo32_against_another_modules_thread_local_is_refused() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let target = "m68k-linux-gnu";
    let lib = object(
        &t,
        target,
        "lib.s",
        ".section .tdata,\"awT\",@progbits\n.globl t\n.type t,@object\n.size t,4\nt: .long 42\n",
    );
    let library = t.path("libt.so");
    success(link_as(&t, false, &library, &[&lib], &["-m", "m68kelf", "-shared", "-soname", "libt.so"]));
    // clang's m68k assembler cannot spell the TLS word: retype an R_68K_32.
    let main = object(&t, target, "main.s", ".type t,@tls_object\n.globl _start\n_start: rts\n.data\n.long t\n");
    retype_elf32_be(&main, 1, 31);
    let image = t.path("image");
    for lld in [false, true] {
        let out = link_as(&t, lld, &image, &[&main, &library], &["-m", "m68kelf", "-no-pie"]);
        refused(out, "unresolvable R_68K_TLS_LDO32 relocation against symbol `t`");
    }
}

/// LLD 23 refuses an absolute `R_390_16`/`R_390_32` field naming a symbol
/// the loader may bind (an undefined weak one in a PIE, a preemptible
/// absolute one in a shared library): "cannot be used against symbol;
/// recompile with -fPIC". bald's ld.lld mode does too; GNU ld links both.
#[test]
fn s390x_lld_narrow_fields_refuse_loader_bound_symbols() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let target = "s390x-linux-gnu";
    let emulation = ["-m", "elf64_s390"];
    let library = data_library(&t, target, &emulation);
    let absolute = object(&t, target, "abs.s", ".globl abs\nabs = 0x1234\n");
    let image = t.path("image");
    for (directive, kind) in [(".short", "R_390_16"), (".long", "R_390_32")] {
        let weak =
            object(&t, target, "weak.s", &format!(".globl _start\n_start: br %r14\n.data\n{directive} w\n.weak w\n"));
        let field = object(&t, target, "field.s", &format!(".data\n{directive} abs\n"));
        for (objects, output, symbol) in [([&weak, &library], "-pie", "w"), ([&field, &absolute], "-shared", "abs")] {
            let objects = objects.map(|path| path.as_path());
            let flags = [&emulation[..], &[output]].concat();
            success(link_as(&t, false, &image, &objects, &flags));
            let what = format!("{kind} against `{symbol}` cannot be used in a position-independent output");
            refused(link_as(&t, true, &image, &objects, &flags), &what);
        }
    }
}

/// Under `-z notext` an executable's `R_390_64` word in `.text` naming a
/// shared library's protected object or function links in both
/// personalities and output kinds: in a PIE it is a symbolic text
/// relocation, as GNU ld and LLD write it, never a COPY or a canonical PLT
/// entry (which a protected definition refuses).
#[test]
fn s390x_notext_text_words_naming_protected_imports_link() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let target = "s390x-linux-gnu";
    let lib = object(
        &t,
        target,
        "lib.s",
        ".data\n.globl pd\n.protected pd\n.type pd,@object\n.size pd,8\npd: .quad 7\n\
         .text\n.globl pf\n.protected pf\n.type pf,@function\npf: br %r14\n",
    );
    let library = t.path("libpd.so");
    success(link_as(&t, false, &library, &[&lib], &["-m", "elf64_s390", "-shared", "-soname", "libpd.so"]));
    let main = object(&t, target, "main.s", ".globl _start\n_start: br %r14\n.balign 8\n.quad pd\n.quad pf\n");
    let image = t.path("image");
    for lld in [false, true] {
        for output in ["-no-pie", "-pie"] {
            success(link_as(&t, lld, &image, &[&main, &library], &["-m", "elf64_s390", output, "-z", "notext"]));
            assert!(records(&image, "R_390_COPY").is_empty(), "lld={lld} {output}");
            // GNU ld's position-dependent executable copies `pd` instead.
            if lld || output == "-pie" {
                for symbol in ["pd", "pf"] {
                    assert!(has_record(&image, "R_390_64", symbol), "lld={lld} {output}: {symbol}");
                }
            }
        }
    }
}

/// In a position-dependent executable an `R_390_PC64` word (`.quad x - .`)
/// naming a shared library's variable, function or an undefined weak symbol
/// holds x - P: GNU ld keeps a dynamic `R_390_PC64` for the variable, LLD
/// copies it, and both resolve the function to its canonical PLT entry and
/// the weak symbol to 0. bald wrote 0 with no record.
#[test]
fn s390x_nopie_pc64_words_naming_imports_hold_their_displacement() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let target = "s390x-linux-gnu";
    let lib = object(
        &t,
        target,
        "lib.s",
        ".data\n.globl v\n.type v,@object\n.size v,8\nv: .quad 7\n\
         .text\n.globl fn\n.type fn,@function\nfn: br %r14\n",
    );
    let library = t.path("libv.so");
    success(link_as(&t, false, &library, &[&lib], &["-m", "elf64_s390", "-shared", "-soname", "libv.so"]));
    let main = object(
        &t,
        target,
        "main.s",
        ".globl _start\n_start: br %r14\n.data\n.balign 8\n.globl wv,wf,ww\n\
         wv: .quad v - .\nwf: .quad fn - .\nww: .quad w - .\n.weak w\n",
    );
    let image = t.path("image");
    for lld in [false, true] {
        success(link_as(&t, lld, &image, &[&main, &library], &["-m", "elf64_s390", "-no-pie"]));
        let (wv, wf, ww) = (sym_addr(&image, "wv"), sym_addr(&image, "wf"), sym_addr(&image, "ww"));
        if lld {
            assert!(has_record(&image, "R_390_COPY", "v"), "{:?}", records(&image, "R_390"));
            assert_eq!(be64_at(&image, wv), sym_addr(&image, "v").wrapping_sub(wv));
        } else {
            let pc64 = records(&image, "R_390_PC64");
            assert!(
                pc64.iter().any(|line| line.starts_with(&format!("{wv:016x}")) && line.contains(" v ")),
                "{pc64:?}"
            );
        }
        let plt = dynamic_value(&image, "fn");
        assert_ne!(plt, 0, "lld={lld}: fn needs a canonical PLT entry");
        assert_eq!(be64_at(&image, wf), plt.wrapping_sub(wf), "lld={lld}");
        assert_eq!(be64_at(&image, ww), 0u64.wrapping_sub(ww), "lld={lld}");
    }
}

/// `larl %rN, f@PLT` in a position-dependent executable naming a shared
/// library's protected function links: GNU ld 2.44 gives it a canonical PLT
/// entry, LLD 23 the PLT entry's address. bald (both personalities) used to
/// refuse it as non-PIC code taking a protected function's address.
#[test]
fn s390x_nopie_larl_plt_to_a_protected_library_function_reaches_its_plt() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let target = "s390x-linux-gnu";
    let lib =
        object(&t, target, "lib.s", ".text\n.globl pf\n.protected pf\n.type pf,@function\npf: lghi %r2, 42\nbr %r14\n");
    let library = t.path("libpf.so");
    success(link_as(&t, false, &library, &[&lib], &["-m", "elf64_s390", "-shared", "-soname", "libpf.so"]));
    let main = object(&t, target, "main.s", ".globl _start\n_start:\nlarl %r1, pf@PLT\nbasr %r14, %r1\nsvc 1\n");
    let image = t.path("image");
    for lld in [false, true] {
        success(link_as(&t, lld, &image, &[&main, &library], &["-m", "elf64_s390", "-no-pie"]));
        assert!(has_record(&image, "R_390_JMP_SLOT", "pf"), "lld={lld}");
        let start = sym_addr(&image, "_start");
        let larl = read_at_va(&image, start, 6);
        assert_eq!(larl[..2], [0xc0, 0x10]);
        let target = start.wrapping_add_signed(2 * i64::from(i32::from_be_bytes(larl[2..].try_into().unwrap())));
        let plt = section_address(&image, ".plt");
        assert!((plt..plt + 0x100).contains(&target), "lld={lld}: larl reaches {target:#x}, .plt at {plt:#x}");
    }
}

/// GNU ld 2.44 links an `R_SH_REL32` word naming an undefined weak symbol
/// in a PIE with a dynamic `R_SH_REL32` the loader fills; bald's GNU mode
/// does too (LLD has no SH; ld.lld mode keeps refusing).
#[test]
fn sh4_gnu_pie_rel32_word_naming_undefined_weak_gets_a_dynamic_record() {
    if !sh4_ready() {
        return;
    }
    let t = TestDir::new();
    let library = sh4_data_library(&t);
    let mut text = SH_RETURN.to_vec();
    text.extend_from_slice(&[0; 4]);
    let word = sh4_object(
        &t.path("word.o"),
        &[(".text", SHF_AX, text, vec![(4, 2, R_SH_REL32)])],
        &[("_start", 0x10, 1, 0), ("w", 0x20, 0, 0)],
    );
    let image = t.path("image");
    let flags = ["-m", "shlelf_linux", "-pie"];
    success(link_as(&t, false, &image, &[&word, &library], &flags));
    assert!(has_record(&image, "R_SH_REL32", "w"), "{:?}", records(&image, "R_SH"));
    refused(link_as(&t, true, &image, &[&word, &library], &flags), "loader-bound weak symbol");
}

/// `R_SH_TLS_LDO_32` against a thread-local another module defines: GNU ld
/// 2.44 refuses ("unresolvable R_SH_TLS_LDO_32 relocation against symbol
/// `t'"), and so does bald in both personalities.
#[test]
fn sh4_ldo32_against_another_modules_thread_local_is_refused() {
    if !sh4_ready() {
        return;
    }
    let t = TestDir::new();
    let lib = sh4_object(&t.path("lib.o"), &[(".tdata", SHF_WAT, vec![42, 0, 0, 0], vec![])], &[("t", 0x16, 1, 4)]);
    let library = t.path("libt.so");
    success(link_as(&t, false, &library, &[&lib], &["-m", "shlelf_linux", "-shared", "-soname", "libt.so"]));
    let main = sh4_object(
        &t.path("main.o"),
        &[(".text", SHF_AX, SH_RETURN.to_vec(), vec![]), (".data", SHF_WA, vec![0; 4], vec![(0, 2, R_SH_TLS_LDO_32)])],
        &[("_start", 0x10, 1, 0), ("t", 0x16, 0, 0)],
    );
    let image = t.path("image");
    for lld in [false, true] {
        let out = link_as(&t, lld, &image, &[&main, &library], &["-m", "shlelf_linux", "-no-pie"]);
        refused(out, "unresolvable R_SH_TLS_LDO_32 relocation against symbol `t`");
    }
}

/// glibc's sparc64 `libc.so.6` carries an undefined `STT_REGISTER`
/// `__thread_self` (%g7) in `.dynsym`. A register reservation is not a
/// symbol reference: GNU ld 2.44 links an executable against such a library
/// without anything defining it, and so does bald in both personalities.
#[test]
fn sparc64_library_register_reservation_is_not_an_undefined_reference() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let target = "sparc64-linux-gnu";
    let lib = object(&t, target, "lib.s", ".globl __thread_self\n.text\n.globl f\n.type f,@function\nf: retl\nnop\n");
    make_register_symbol(&lib, "__thread_self", 7, false);
    let library = t.path("libr.so");
    success(link_as(&t, false, &library, &[&lib], &["-m", "elf64_sparc", "-shared", "-soname", "libr.so"]));
    let dynsym = readelf_stdout(&["--dyn-syms", "-W"], &library);
    assert!(dynsym.lines().any(|line| line.contains("REGISTER") && line.ends_with("__thread_self")), "{dynsym}");
    let main = object(&t, target, "main.s", ".text\n.globl _start\n_start: retl\nnop\n");
    let image = t.path("image");
    for lld in [false, true] {
        success(link_as(&t, lld, &image, &[&main, &library], &["-m", "elf64_sparc", "-no-pie"]));
    }
}

/// A shared library whose object reserves a register (`.register %g2,
/// #scratch`) exports the reservation as GNU ld writes it: an
/// `STT_REGISTER` `.dynsym` entry whose `st_value` is the register number
/// (GNU ld refuses to link against one with 0: "only registers %g[2367] can
/// be declared using STT_REGISTER") and a `DT_SPARC_REGISTER` tag.
#[test]
fn sparc64_dynamic_register_symbols_carry_the_register_number() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let lib = object(
        &t,
        "sparc64-linux-gnu",
        "lib.s",
        ".globl scratch\n.text\n.balign 4\n.globl f\n.type f,@function\nf: mov 1, %g2\nretl\nmov %g2, %o0\n",
    );
    make_register_symbol(&lib, "scratch", 2, true);
    let library = t.path("libr.so");
    for lld in [false, true] {
        success(link_as(&t, lld, &library, &[&lib], &["-m", "elf64_sparc", "-shared", "-soname", "libr.so"]));
        let dynsym = readelf_stdout(&["--dyn-syms", "-W"], &library);
        let register = dynsym.lines().find(|line| line.contains("REGISTER")).unwrap_or_else(|| panic!("{dynsym}"));
        let value = u64::from_str_radix(register.split_whitespace().nth(1).unwrap(), 16).unwrap();
        assert_eq!(value, 2, "lld={lld}: {register}");
        let dynamic = readelf_stdout(&["-dW"], &library);
        assert!(dynamic.contains("0x0000000070000001") || dynamic.contains("SPARC_REGISTER"), "{dynamic}");
    }
}

/// A writable word naming a shared library's IFUNC with an addend (`.xword
/// f+8`) in a position-dependent executable: GNU ld 2.44 gives the IFUNC a
/// canonical PLT entry and the word is that entry plus 8, with no symbolic
/// `R_SPARC_64` (glibc would call resolver+8 for one).
#[test]
fn sparc64_nopie_ifunc_word_with_addend_is_its_canonical_plt_entry() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let target = "sparc64-linux-gnu";
    let lib = object(&t, target, "lib.s", ".text\n.balign 4\n.globl f\n.type f,@gnu_indirect_function\nf: retl\nnop\n");
    let library = t.path("libf.so");
    success(link_as(&t, false, &library, &[&lib], &["-m", "elf64_sparc", "-shared", "-soname", "libf.so"]));
    let main = object(
        &t,
        target,
        "main.s",
        ".text\n.balign 4\n.globl _start\n_start: retl\nnop\n.data\n.balign 8\n.globl w\nw: .xword f+8\n",
    );
    let image = t.path("image");
    for lld in [false, true] {
        success(link_as(&t, lld, &image, &[&main, &library], &["-m", "elf64_sparc", "-no-pie"]));
        assert!(!has_record(&image, "R_SPARC_64", "f"), "lld={lld}: {:?}", records(&image, "R_SPARC"));
        let plt = dynamic_value(&image, "f");
        assert_ne!(plt, 0, "lld={lld}: f needs a canonical PLT entry");
        assert_eq!(be64_at(&image, sym_addr(&image, "w")), plt + 8, "lld={lld}");
    }
}

/// GNU ld checks `R_SPARC_8`, `R_SPARC_16` and `R_SPARC_UA16` as bitfields
/// (-2^n .. 2^n - 1): S+A = -129 or -32769 links and is written truncated.
/// bald's GNU mode does too; ld.lld mode keeps the signed-or-unsigned range
/// (LLD 23 supports none of these types).
#[test]
fn sparc64_gnu_narrow_absolute_fields_take_bitfield_range() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let target = "sparc64-linux-gnu";
    let fields = object(
        &t,
        target,
        "fields.s",
        ".text\n.balign 4\n.globl _start\n_start: retl\nnop\n.data\n.globl f8,f16,fua\n\
         f8: .reloc ., R_SPARC_8, far-129\n.byte 0\n.balign 2\n\
         f16: .reloc ., R_SPARC_16, far-32769\n.half 0\nfua: .reloc ., R_SPARC_UA16, far-32769\n.half 0\n",
    );
    let far = object(&t, target, "far.s", ".globl far\nfar = 0\n");
    let image = t.path("image");
    let flags = ["-m", "elf64_sparc", "-static"];
    success(link_as(&t, false, &image, &[&fields, &far], &flags));
    assert_eq!(read_at_va(&image, sym_addr(&image, "f8"), 1), [0x7f]);
    assert_eq!(read_at_va(&image, sym_addr(&image, "f16"), 2), [0x7f, 0xff]);
    assert_eq!(read_at_va(&image, sym_addr(&image, "fua"), 2), [0x7f, 0xff]);
    refused(link_as(&t, true, &image, &[&fields, &far], &flags), "out of range");
}

/// An `R_SPARC_TLS_DTPOFF64`/`DTPOFF32` word in an allocated section holds
/// the variable's offset in its module's TLS block, as GNU ld 2.44 writes it
/// in every output kind (LLD 23 has neither type). bald refused both as
/// unsupported.
#[test]
fn sparc64_dtpoff_words_in_allocated_sections_hold_the_block_offset() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let main = object(
        &t,
        "sparc64-linux-gnu",
        "main.s",
        ".text\n.balign 4\n.globl _start\n_start: retl\nnop\n.data\n.balign 8\n.globl w64,w32\n\
         w64: .reloc ., R_SPARC_TLS_DTPOFF64, y\n.xword 0\nw32: .reloc ., R_SPARC_TLS_DTPOFF32, y\n.word 0\n\
         .section .tdata,\"awT\",@progbits\n.balign 8\nx: .xword 1\ny: .xword 2\n",
    );
    let image = t.path("image");
    for lld in [false, true] {
        for output in ["-static", "-no-pie", "-pie", "-shared"] {
            success(link_as(&t, lld, &image, &[&main], &["-m", "elf64_sparc", output]));
            let what = format!("lld={lld} {output}");
            assert_eq!(be64_at(&image, sym_addr(&image, "w64")), 8, "{what}");
            assert_eq!(read_at_va(&image, sym_addr(&image, "w32"), 4), [0, 0, 0, 8], "{what}");
        }
    }
}

/// In a `-z notext` shared library the instruction pieces of an absolute
/// address (`%hi`/`%lo`, `%h44`/`%m44`/`%l44`, `%hh`/`%hm`/`%lm`) naming a
/// preemptible absolute symbol are symbolic text relocations in GNU mode,
/// as GNU ld 2.44 writes them, so an executable that interposes the symbol
/// is seen; ld.lld mode refuses them as LLD 23 does ("recompile with -fPIC").
#[test]
fn sparc64_shared_notext_address_pieces_naming_preemptible_absolutes_stay_symbolic() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let target = "sparc64-linux-gnu";
    let absolute = object(&t, target, "abs.s", ".globl abs\nabs = 0x1234\n");
    let image = t.path("image");
    for (code, kinds) in [
        ("sethi %hi(abs), %o0\nor %o0, %lo(abs), %o0", &["R_SPARC_HI22", "R_SPARC_LO10"][..]),
        (
            "sethi %h44(abs), %o0\nor %o0, %m44(abs), %o0\nor %o0, %l44(abs), %o0",
            &["R_SPARC_H44", "R_SPARC_M44", "R_SPARC_L44"],
        ),
        (
            "sethi %hh(abs), %o0\nor %o0, %hm(abs), %o0\nsethi %lm(abs), %o1",
            &["R_SPARC_HH22", "R_SPARC_HM10", "R_SPARC_LM22"],
        ),
    ] {
        let pieces = object(
            &t,
            target,
            "pieces.s",
            &format!(".text\n.balign 4\n.globl f\n.type f,@function\nf: {code}\nretl\nnop\n"),
        );
        let flags = ["-m", "elf64_sparc", "-shared", "-z", "notext"];
        success(link_as(&t, false, &image, &[&pieces, &absolute], &flags));
        for kind in kinds {
            assert!(has_record(&image, kind, "abs"), "{kind}: {:?}", records(&image, "R_SPARC"));
        }
        let what = format!("{} against `abs` cannot be used in a position-independent output", kinds[0]);
        refused(link_as(&t, true, &image, &[&pieces, &absolute], &flags), &what);
    }
}

/// Under `-z notext` a PIE's `R_SPARC_64` word in `.text` naming a shared
/// library's protected object is a symbolic text relocation, as GNU ld 2.44
/// writes it, not a COPY (which a protected definition refuses).
#[test]
fn sparc64_pie_notext_text_word_naming_protected_import_stays_symbolic() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let target = "sparc64-linux-gnu";
    let lib = object(
        &t,
        target,
        "lib.s",
        ".data\n.globl pd\n.protected pd\n.type pd,@object\n.size pd,8\n.balign 8\npd: .xword 7\n",
    );
    let library = t.path("libpd.so");
    success(link_as(&t, false, &library, &[&lib], &["-m", "elf64_sparc", "-shared", "-soname", "libpd.so"]));
    let main = object(&t, target, "main.s", ".text\n.balign 8\n.globl _start\n_start: retl\nnop\n.xword pd\n");
    let image = t.path("image");
    for lld in [false, true] {
        success(link_as(&t, lld, &image, &[&main, &library], &["-m", "elf64_sparc", "-pie", "-z", "notext"]));
        assert!(has_record(&image, "R_SPARC_64", "pd"), "lld={lld}: {:?}", records(&image, "R_SPARC"));
        assert!(records(&image, "R_SPARC_COPY").is_empty(), "lld={lld}");
    }
}
