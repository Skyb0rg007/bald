#![cfg(target_os = "linux")]
//! Round-34 audit of output symbol values and attributes (SYMVAL): how
//! linker-defined symbols, `--defsym` symbols, absolute symbols and demoted
//! hidden symbols get their `st_value`, `st_shndx`, `st_info` and `st_other`,
//! against GNU ld 2.44 (x86-64 cross build; 2.42 agrees on every case here)
//! and LLD 23.1.1 (`target/reference-lld/*/ld.lld`).

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::Command;

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit34-symval-{name}-{}", std::process::id()));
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

fn gas(dir: &Path, name: &str, source: &str) -> PathBuf {
    let src = dir.join(format!("{name}.s"));
    std::fs::write(&src, format!("{source}\n.section .note.GNU-stack,\"\",@progbits\n")).unwrap();
    let obj = dir.join(format!("{name}.o"));
    let out = Command::new("as").arg(&src).arg("-o").arg(&obj).output().unwrap();
    assert!(out.status.success(), "as: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

fn linked(dir: &Path, personality: &str, args: &[&str]) {
    let out =
        Command::new(driver(dir, personality)).current_dir(dir).env("BALD_CACHE", "0").args(args).output().unwrap();
    assert!(out.status.success(), "bald as {personality} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

fn readelf(args: &[&str], image: &Path) -> String {
    let out = Command::new("readelf").args(args).arg(image).output().unwrap();
    assert!(out.status.success(), "readelf: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

/// One symbol table entry, with its section spelled by name.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    value: u64,
    kind: String,
    bind: String,
    vis: String,
    /// `ABS`, `UND` or the output section's name.
    section: String,
}

fn section_names(image: &Path) -> Vec<(String, String)> {
    readelf(&["-S", "-W"], image)
        .lines()
        .filter_map(|line| {
            let rest = line.trim_start().strip_prefix('[')?;
            let (index, rest) = rest.split_once(']')?;
            Some((index.trim().to_string(), rest.split_whitespace().next()?.to_string()))
        })
        .collect()
}

/// The `.symtab` (or `.dynsym`, `dynamic`) entry named `name`.
fn symbol(image: &Path, dynamic: bool, name: &str) -> Option<Entry> {
    let sections = section_names(image);
    let table = if dynamic { "--dyn-syms" } else { "-s" };
    let text = readelf(&["-W", table], image);
    let mut in_table = false;
    for line in text.lines() {
        if line.starts_with("Symbol table") {
            in_table = dynamic == line.contains(".dynsym");
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if in_table && fields.len() >= 8 && fields[7] == name {
            let section = sections
                .iter()
                .find(|(index, _)| index == fields[6])
                .map_or_else(|| fields[6].to_string(), |(_, name)| name.clone());
            return Some(Entry {
                value: u64::from_str_radix(fields[1], 16).unwrap(),
                kind: fields[3].to_string(),
                bind: fields[4].to_string(),
                vis: fields[5].to_string(),
                section,
            });
        }
    }
    None
}

fn entry(image: &Path, dynamic: bool, name: &str) -> Entry {
    symbol(image, dynamic, name).unwrap_or_else(|| panic!("no {name} in {}", readelf(&["-sW"], image)))
}

const START: &str = ".text\n.globl _start\n_start: ret\n";

/// Severity: wrong-output (low, `.symtab` metadata); regression from
/// 3e1eb466e3 (the A34-ELFIN-04 repair).
/// Reference: LLD 23 demotes hidden and internal definitions to `STB_LOCAL`
/// in `.symtab` and keeps their `st_other` visibility (`LOCAL HIDDEN`,
/// `LOCAL INTERNAL`); only GNU ld clears it.
/// Repro: `.hidden hf; .internal inf; .globl hf, inf` (and a hidden
/// absolute), `ld.lld -pie`. LLD writes `LOCAL HIDDEN`/`LOCAL INTERNAL`;
/// bald writes `LOCAL DEFAULT` unless some input has versioned globals.
/// Offending function: crates/bald-layout-assign/src/lib.rs (the `.symtab`
/// compaction passes `versions`, or `false` on the fast path, as the `lld`
/// argument of `symtab_record_unless`, which clears visibility unless
/// `lld`).
#[test]
fn a34_symval_01_lld_demoted_hidden_symbols_keep_visibility() {
    let t = scratch("01");
    gas(
        &t,
        "h",
        ".globl _start, hf, inf, habs\n.hidden hf\n.internal inf\n.hidden habs\nhabs = 5\n.text\n_start: ret\nhf: ret\ninf: ret\n",
    );
    for mode in [&[][..], &["-pie"], &["-shared"]] {
        let args: Vec<&str> = mode.iter().copied().chain(["h.o", "-o", "out"]).collect();
        linked(&t, "ld.lld", &args);
        let out = t.join("out");
        for (name, vis) in [("hf", "HIDDEN"), ("inf", "INTERNAL"), ("habs", "HIDDEN")] {
            let e = entry(&out, false, name);
            assert_eq!((e.bind.as_str(), e.vis.as_str()), ("LOCAL", vis), "{name} under {mode:?}: {e:?}");
        }
    }
}

/// Severity: wrong-output (low; `.dynsym` `st_shndx` is loader-visible:
/// glibc's `SYMBOL_ADDRESS` adds no load bias to an `SHN_ABS` symbol).
/// Reference: GNU ld 2.42/2.44 define `__executable_start` relative to the
/// image (the first output section's index, as for `__ehdr_start`), in
/// `.symtab` and, under `-pie -E`, in `.dynsym`.
/// Repro: an object naming `__executable_start`; `ld -pie -E` (and plain
/// `ld`). GNU: `GLOBAL DEFAULT 1`; bald: `GLOBAL DEFAULT ABS` in both tables.
/// Offending function: crates/bald-layout-assign-values/src/lib.rs
/// `resolve_general` (`Definition::LinkerDefined`: only `__ehdr_start` takes
/// the first allocated section; `__executable_start` falls to
/// `script_symbol_shndx`, which finds no section at the image base).
#[test]
fn a34_symval_02_gnu_executable_start_is_image_relative() {
    let t = scratch("02");
    gas(&t, "a", &format!("{START}.data\n.quad __executable_start, __ehdr_start\n"));
    for (mode, tables) in [(&["-pie", "-E"][..], &[false, true][..]), (&[], &[false])] {
        let args: Vec<&str> = mode.iter().copied().chain(["a.o", "-o", "out"]).collect();
        linked(&t, "ld", &args);
        let out = t.join("out");
        let ehdr = entry(&out, false, "__ehdr_start");
        for &dynamic in tables {
            let e = entry(&out, dynamic, "__executable_start");
            assert_eq!(e.section, ehdr.section, "{mode:?} dynamic={dynamic}: {e:?} vs __ehdr_start {ehdr:?}");
        }
    }
}

/// Severity: wrong-output (low, `.symtab` metadata).
/// Reference: LLD 23 `addOptionalRegular` defines `__executable_start`,
/// `__dso_handle`, the `__preinit_array_*`/`__init_array_*`/`__fini_array_*`
/// bounds and `__rela_iplt_*` as `STV_HIDDEN`, so `.symtab` holds them as
/// `LOCAL HIDDEN`; an absent array's bounds (like `__executable_start`) are
/// relative to the ELF header (section index of the first section), never
/// `SHN_ABS`.
/// Repro: an object naming them, `ld.lld -pie`. LLD: `LOCAL HIDDEN` and a
/// section index; bald: `GLOBAL DEFAULT`, `ABS` for the header-relative ones.
/// Offending function: crates/bald-layout-assign-values/src/lib.rs
/// `resolve_general` (`Definition::LinkerDefined` binding is `STB_LOCAL` in
/// ld.lld mode only for `__ehdr_start`/`_TLS_MODULE_BASE_`/`.TOC.`).
#[test]
fn a34_symval_03_lld_reserved_symbols_are_local_hidden_and_relative() {
    let t = scratch("03");
    gas(
        &t,
        "a",
        &format!(
            "{START}.section .init_array,\"aw\",@init_array\n.quad _start\n.data\n.quad __executable_start, __dso_handle, __init_array_start, __init_array_end, __preinit_array_start, __fini_array_end\n"
        ),
    );
    linked(&t, "ld.lld", &["-pie", "a.o", "-o", "out"]);
    let out = t.join("out");
    for name in [
        "__executable_start",
        "__dso_handle",
        "__init_array_start",
        "__init_array_end",
        "__preinit_array_start",
        "__fini_array_end",
    ] {
        let e = entry(&out, false, name);
        assert!(e.bind == "LOCAL" && e.vis == "HIDDEN" && e.section != "ABS", "{name}: {e:?}");
    }
}

/// Severity: wrong-output (low; equal bounds, so glibc's loop is empty
/// either way).
/// Reference: LLD 23 defines `__rela_iplt_start`/`__rela_iplt_end` in a
/// non-PIC link relative to the ELF header (`addOptionalRegular(...,
/// Out::elfHeader, 0)`) and moves them only when `.rela.iplt` exists, so
/// without IRELATIVE records both are the image base (0x200000).
/// Repro: a static `ld.lld` link naming both with no IFUNC. LLD: both
/// 0x200000; bald: both 0 (`ABS`).
/// Offending function: crates/bald-layout-assign-values/src/lib.rs
/// `linker_value` (`rela_iplt_bounds` is `(0, 0)` without `.rela.iplt`).
#[test]
fn a34_symval_04_lld_empty_rela_iplt_bounds_are_the_image_base() {
    let t = scratch("04");
    gas(&t, "a", &format!("{START}.data\n.quad __rela_iplt_start, __rela_iplt_end, __ehdr_start\n"));
    linked(&t, "ld.lld", &["a.o", "-o", "out"]);
    let out = t.join("out");
    let base = entry(&out, false, "__ehdr_start").value;
    assert_eq!(base, 0x200000);
    for name in ["__rela_iplt_start", "__rela_iplt_end"] {
        let e = entry(&out, false, name);
        assert_eq!(e.value, base, "{name}: {e:?}");
    }
}

/// Severity: wrong-output (low, `st_shndx` of exported symbols).
/// Reference: GNU ld 2.42/2.44 attribute a symbol that ends a section to
/// that section: `_edata`/`edata` to the last data section (the orphan `foo`
/// after `.data`, value at its end), `__init_array_end` (assigned inside the
/// `.init_array` statement) to `.init_array`.
/// Repro: `.data`, `.bss`, an `.init_array` entry and a writable orphan
/// `foo`, `ld`. GNU: `_edata` in `foo`, `__init_array_end` in `.init_array`;
/// bald: `.bss` and `.got.plt` (the sections starting there).
/// Offending function: crates/bald-layout-symbol-range/src/lib.rs
/// `section_of_value` (a section that contains the address wins over one
/// that ends there), via `script_symbol_shndx`.
#[test]
fn a34_symval_05_gnu_end_symbols_name_the_section_they_end() {
    let t = scratch("05");
    gas(
        &t,
        "a",
        &format!(
            "{START}.data\n.quad _edata, edata, __init_array_end\n.bss\n.zero 16\n.section .init_array,\"aw\",@init_array\n.quad _start\n.section foo,\"aw\"\n.quad 2\n"
        ),
    );
    linked(&t, "ld", &["a.o", "-o", "out"]);
    let out = t.join("out");
    for (name, section) in [("_edata", "foo"), ("edata", "foo"), ("__init_array_end", ".init_array")] {
        let e = entry(&out, false, name);
        assert_eq!(e.section, section, "{name}: {e:?}");
    }
}

/// Severity: wrong-output (low, `st_shndx` of exported symbols).
/// Reference: LLD 23 defines `_edata`/`edata` at the end of the last
/// non-`SHT_NOBITS` output section (`ElfSym::edata*->section = last`,
/// value its size) and `__init_array_end` as `addOptionalRegular(end, os,
/// -1)` of `.init_array` itself.
/// Repro: as A34-SYMVAL-05 under `ld.lld -pie`. LLD: `_edata` at the end of
/// its last PROGBITS section and `__init_array_end` in `.init_array`; bald:
/// `.bss` and `.dynamic` (the sections starting there).
/// Offending function: crates/bald-layout-symbol-range/src/lib.rs
/// `section_of_value`, via `script_symbol_shndx`.
#[test]
fn a34_symval_06_lld_end_symbols_name_the_section_they_end() {
    let t = scratch("06");
    gas(
        &t,
        "a",
        &format!(
            "{START}.data\n.quad _edata, edata, __init_array_end\n.bss\n.zero 16\n.section .init_array,\"aw\",@init_array\n.quad _start\n.section foo,\"aw\"\n.quad 2\n"
        ),
    );
    linked(&t, "ld.lld", &["-pie", "a.o", "-o", "out"]);
    let out = t.join("out");
    for name in ["_edata", "edata"] {
        let e = entry(&out, false, name);
        assert_ne!(e.section, ".bss", "{name} must end the last PROGBITS section: {e:?}");
    }
    let e = entry(&out, false, "__init_array_end");
    assert_eq!(e.section, ".init_array", "{e:?}");
}

/// Severity: wrong-output (low, `.symtab` type).
/// Reference: GNU ld 2.42/2.44 always type `_DYNAMIC` and
/// `_GLOBAL_OFFSET_TABLE_` `STT_OBJECT` (elflink.c
/// `_bfd_elf_define_linkage_sym`), referenced or not, and force them local
/// (`LOCAL DEFAULT` in `.symtab`).
/// Repro: an object whose data names both, `ld -shared` and `ld -pie`. GNU:
/// `OBJECT LOCAL DEFAULT`; bald: `NOTYPE` (an unreferenced one is `OBJECT`),
/// and under `-pie` `_DYNAMIC` is `GLOBAL HIDDEN`.
/// Offending function: crates/bald-layout-assign-values/src/lib.rs
/// `resolve_general` (`Definition::LinkerDefined` takes `STT_NOTYPE`; only
/// `bald-layout-assign-records` `metadata_locals`, for unreferenced
/// anchors, writes `STT_OBJECT`).
#[test]
fn a34_symval_07_gnu_referenced_dynamic_and_got_are_objects() {
    let t = scratch("07");
    gas(&t, "a", &format!("{START}.data\n.quad _DYNAMIC, _GLOBAL_OFFSET_TABLE_\n"));
    for mode in ["-shared", "-pie"] {
        linked(&t, "ld", &[mode, "a.o", "-o", "out"]);
        let out = t.join("out");
        for name in ["_DYNAMIC", "_GLOBAL_OFFSET_TABLE_"] {
            let e = entry(&out, false, name);
            assert_eq!(
                (e.kind.as_str(), e.bind.as_str(), e.vis.as_str()),
                ("OBJECT", "LOCAL", "DEFAULT"),
                "{mode} {name}: {e:?}"
            );
        }
    }
}

/// Severity: wrong-output (low, `.symtab` type and visibility).
/// Reference: LLD 23 defines `_DYNAMIC` and `_GLOBAL_OFFSET_TABLE_` as
/// `STT_NOTYPE`, `STV_HIDDEN` (`LOCAL HIDDEN` in `.symtab`), referenced or
/// not.
/// Repro: `ld.lld -shared` of an object naming both, and of one naming
/// neither. LLD: `NOTYPE LOCAL HIDDEN` in both links; bald: `NOTYPE LOCAL
/// DEFAULT` when referenced, `OBJECT LOCAL HIDDEN` when not.
/// Offending function: crates/bald-layout-assign-values/src/lib.rs
/// `resolve_general` (visibility) and crates/bald-layout-assign-records
/// `metadata_locals` (`STT_OBJECT` in ld.lld mode).
#[test]
fn a34_symval_08_lld_dynamic_and_got_are_notype_hidden() {
    let t = scratch("08");
    gas(&t, "a", &format!("{START}.data\n.quad _DYNAMIC, _GLOBAL_OFFSET_TABLE_\n"));
    gas(&t, "b", &format!("{START}.data\n.quad 0\n"));
    for object in ["a.o", "b.o"] {
        linked(&t, "ld.lld", &["-shared", object, "-o", "out"]);
        let out = t.join("out");
        let e = entry(&out, false, "_DYNAMIC");
        assert_eq!((e.kind.as_str(), e.vis.as_str()), ("NOTYPE", "HIDDEN"), "_DYNAMIC from {object}: {e:?}");
        if let Some(e) = symbol(&out, false, "_GLOBAL_OFFSET_TABLE_") {
            assert_eq!((e.kind.as_str(), e.vis.as_str()), ("NOTYPE", "HIDDEN"), "GOT from {object}: {e:?}");
        }
    }
}

/// `(st_name, st_shndx)` of every `STT_SECTION` entry of a little-endian
/// ELF64 image's `.symtab`.
fn section_symbols(image: &Path) -> Vec<(u32, u16)> {
    let data = std::fs::read(image).unwrap();
    let word = |at: usize| u64::from_le_bytes(data[at..at + 8].try_into().unwrap());
    let half = |at: usize| u16::from_le_bytes(data[at..at + 2].try_into().unwrap());
    let long = |at: usize| u32::from_le_bytes(data[at..at + 4].try_into().unwrap());
    let (shoff, shentsize, shnum) = (word(0x28) as usize, usize::from(half(0x3a)), usize::from(half(0x3c)));
    let mut out = Vec::new();
    for index in 0..shnum {
        let header = shoff + index * shentsize;
        if long(header + 4) != 2 {
            continue;
        }
        let (offset, size, entsize) =
            (word(header + 24) as usize, word(header + 32) as usize, word(header + 56) as usize);
        for entry in (offset..offset + size).step_by(entsize) {
            if data[entry + 4] & 0xf == 3 {
                out.push((long(entry), half(entry + 6)));
            }
        }
    }
    out
}

/// Severity: wrong-output (low, `.symtab`/`.strtab` bytes).
/// Reference: GNU ld 2.42/2.44 and LLD 18/23 write the `STT_SECTION`
/// symbols of an `--emit-relocs` output with `st_name` 0 (readers print the
/// section's name from `st_shndx`).
/// Repro: `ld -q` / `ld.lld -q` of any object. References: every section
/// symbol has `st_name` 0; bald points each at a copy of the section name in
/// `.strtab`.
/// Offending function: crates/bald-layout-assign-relocs/src/lib.rs `build`
/// (`section_syms`: "Named, as ld names them").
#[test]
fn a34_symval_09_emit_relocs_section_symbols_are_unnamed() {
    let t = scratch("09");
    gas(&t, "a", &format!("{START}.data\n.quad _start\n"));
    for personality in ["ld", "ld.lld"] {
        linked(&t, personality, &["-q", "a.o", "-o", "out"]);
        let symbols = section_symbols(&t.join("out"));
        assert!(!symbols.is_empty(), "{personality}: no section symbols");
        assert!(symbols.iter().all(|&(name, _)| name == 0), "{personality}: {symbols:?}");
    }
}

/// Severity: wrong-output (low, `.symtab` contents).
/// Reference: LLD 23 `Writer::addSectionSymbols` (under `--emit-relocs`)
/// adds an `STT_SECTION` symbol only for an output section holding an input
/// section that is not synthetic (or is a merge section); `.dynsym`,
/// `.dynstr`, `.hash`/`.gnu.hash`, `.rela.dyn`, `.dynamic` and `.got.plt`
/// get none.
/// Repro: an object with `.text` and `.data` naming `_GLOBAL_OFFSET_TABLE_`,
/// `ld.lld -q -pie`. LLD: section symbols for `.text` and `.data` (and
/// `.comment`) only; bald: one per output section, the synthetic ones too
/// (GNU ld's rule).
/// Offending function: crates/bald-layout-assign-relocs/src/lib.rs `build`
/// (`named_sec` keeps every output section but the new relocation sections).
#[test]
fn a34_symval_10_lld_emit_relocs_has_no_synthetic_section_symbols() {
    let t = scratch("10");
    gas(&t, "a", &format!("{START}.data\n.quad _start\n.quad _GLOBAL_OFFSET_TABLE_\n"));
    linked(&t, "ld.lld", &["-q", "-pie", "a.o", "-o", "out"]);
    let out = t.join("out");
    let names: std::collections::HashMap<String, String> = section_names(&out).into_iter().collect();
    let named: Vec<String> = section_symbols(&out)
        .into_iter()
        .map(|(_, shndx)| names.get(&shndx.to_string()).cloned().unwrap_or_default())
        .collect();
    for synthetic in [".dynsym", ".dynstr", ".hash", ".gnu.hash", ".rela.dyn", ".dynamic", ".got.plt"] {
        assert!(!named.iter().any(|n| n == synthetic), "section symbol for {synthetic}: {named:?}");
    }
    assert!(named.iter().any(|n| n == ".text"), "{named:?}");
}

/// Severity: wrong-output (low, `.dynsym`/`.symtab` type).
/// Reference: GNU ld 2.42/2.44 `-shared --no-define-common` leave each
/// common symbol undefined but keep it `STT_OBJECT` in `.dynsym` and
/// `.symtab` (`UND OBJECT`), as the common it was.
/// Repro: `.comm cm,8,8` naming data, `ld -shared --no-define-common`.
/// GNU: `cm` `OBJECT UND`; bald: `NOTYPE UND`.
/// Offending function: crates/bald-elf-finish-resolution/src/post_resolution.rs
/// `apply` sets `Definition::Dynamic { sym_type: STT_OBJECT, .. }`, but the
/// import records take the reference's `undef_type` (`NOTYPE`).
#[test]
fn a34_symval_11_gnu_no_define_common_imports_stay_objects() {
    let t = scratch("11");
    gas(&t, "a", ".comm cm,8,8\n.data\n.quad cm\n");
    linked(&t, "ld", &["-shared", "--no-define-common", "a.o", "-o", "out"]);
    let out = t.join("out");
    for dynamic in [true, false] {
        let e = entry(&out, dynamic, "cm");
        assert_eq!((e.kind.as_str(), e.section.as_str()), ("OBJECT", "UND"), "dynamic={dynamic}: {e:?}");
    }
}

/// Severity: wrong-output (low, `.symtab` binding).
/// Reference: GNU ld 2.42/2.44 apply a version script's `local:` only to
/// symbols that could be dynamic; a static non-PIE executable (no dynamic
/// sections) keeps every global `GLOBAL` in `.symtab`. (With a shared
/// library on the line, or `-pie`/`-shared`, GNU localizes them, as bald
/// does; LLD 23 localizes them in every link.)
/// Repro: `{ global: keep; local: *; };`, `ld --version-script=v.map` of an
/// object defining `_start`, `keep`, `hide`. GNU: all three `GLOBAL`; bald:
/// `_start` and `hide` `LOCAL`. (Lead from FIXREGRESS3.)
/// Offending function: crates/bald-layout-assign/src/lib.rs (calls
/// `bald-layout-assign-records` `localize_script_records` whenever a version
/// script is given, without GNU's dynamic-output condition).
#[test]
fn a34_symval_12_gnu_static_executable_ignores_version_script_locals() {
    let t = scratch("12");
    gas(&t, "a", ".globl _start, keep, hide\n.text\n_start: ret\nkeep: ret\nhide: ret\n");
    std::fs::write(t.join("v.map"), "{ global: keep; local: *; };\n").unwrap();
    for mode in [&[][..], &["-static"]] {
        let args: Vec<&str> = mode.iter().copied().chain(["--version-script=v.map", "a.o", "-o", "out"]).collect();
        linked(&t, "ld", &args);
        for name in ["_start", "keep", "hide"] {
            let e = entry(&t.join("out"), false, name);
            assert_eq!(e.bind, "GLOBAL", "{mode:?} {name}: {e:?}");
        }
    }
}
