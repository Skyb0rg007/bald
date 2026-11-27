//! PDB coordinates of debug records and publics naming imports and other
//! synthetic targets, across merges and warm edits, against lld-link.

use crate::lld_link_fixture::ARCHES;
use crate::lld_link_fixture::Arch;
use crate::lld_link_fixture::Fixture;
use crate::lld_link_fixture::LINKERS;
use crate::lld_link_fixture::Linker;
use crate::lld_link_fixture::available;
use crate::lld_link_fixture::record;
use crate::lld_link_fixture::u32_at;

#[test]
fn merged_import_debug_records_use_image_coordinates() {
    if !available(&["llvm-pdbutil"]) {
        return;
    }
    let f = Fixture::new();
    let import = f.imp("api", "sample.dll", Arch::X64, 0);
    for symbol in ["api", "__imp_api"] {
        let entry = f.entry(Arch::X64, &format!(".data\n.quad {symbol}\n{}", Fixture::debug(symbol)));
        for linker in LINKERS {
            let flags = ["/merge:.rdata=.data", "/merge:.rdata=.rdata"];
            let (image, dump, _) = f.pdb(linker, "merged-debug", &[&entry, &import], &flags);
            let (_, number, offset) = record(&dump, "v", "type").expect("no `v` record");
            assert_eq!((number, offset), image.coordinate(image.data_pointer(8, 0)), "{symbol} {linker:?}");
        }
    }
}

#[derive(Debug, PartialEq)]
enum Coordinate {
    /// An absolute's record: whether it names the section past the last,
    /// and its offset.
    Absolute(bool, u32),
    Mapped,
}

#[test]
fn synthetic_debug_targets_agree_across_edited_merged_pdbs() {
    if !available(&["llvm-pdbutil"]) {
        return;
    }
    let mut f = Fixture::new();
    let absolute = ".globl absolute\nabsolute=42\n";
    let cases = [
        ("api", ""),
        ("__imp_api", ""),
        ("absolute", absolute),
        ("__ImageBase", ""),
        ("local_api", ".text\n.globl local_api\nlocal_api:ret\n"),
        ("api", ".text\n.globl api\napi:ret\n"),
        ("__imp_api", ".text\n.globl api\napi:ret\n"),
        (
            "typed_alias",
            ".text\n.globl typed_target\n.def typed_target;.scl 2;.type 32;.endef\ntyped_target:ret\n.weak typed_alias\n.set typed_alias,typed_target\n",
        ),
        ("alias_import", ".weak alias_import\n.set alias_import,api\n"),
        ("alias_abs", ".weak alias_abs\n.set alias_abs,absolute\n.globl absolute\nabsolute=42\n"),
        ("alias", ".text\n.globl replacement\nreplacement:ret\n.weak alias\n.set alias,replacement\n"),
    ];
    for arch in ARCHES {
        let import = f.imp("api", "sample.dll", arch, 0);
        for (symbol, definition) in cases {
            let symbol = if arch == Arch::I386 && symbol == "__ImageBase" { "___ImageBase" } else { symbol };
            let unmapped = ["absolute", "__ImageBase", "___ImageBase", "alias_abs"].contains(&symbol);
            let extra = f.cc("debug-provider", if definition.is_empty() { ".text\nnop\n" } else { definition }, arch);
            let mut inputs = vec![extra.clone()];
            if !definition.contains(".globl api\n") {
                inputs.push(import.clone());
            }
            for (growth, merge) in [(0, false), (0, false), (1024, false), (1024, true), (0, false)] {
                let source =
                    format!(".space {growth},0x90\n.data\n{} {symbol}\n{}", arch.word(), Fixture::debug(symbol));
                inputs.insert(0, f.entry(arch, &source));
                let mut normalized = Vec::new();
                let mut publics = Vec::new();
                for (linker, cached) in [(Linker::Lld, false), (Linker::Bald, false), (Linker::Bald, true)] {
                    f.cache = cached.then(|| f.path(&format!("synthetic-debug-cache-{symbol}")));
                    let mut flags = vec!["/incremental"];
                    if merge {
                        flags.extend(["/merge:.rdata=.data", "/merge:.text=.code"]);
                    }
                    if linker == Linker::Bald {
                        flags.extend(["--no-fork", "--threads=1", "--stats"]);
                    }
                    let name = if cached { "synthetic-debug-cached" } else { "synthetic-debug-fresh" };
                    let (image, dump, _) = f.pdb(linker, name, &inputs, &flags);
                    let context = format!("{arch:?} {symbol} {growth} {merge} {linker:?} cached={cached}");
                    let (_, number, offset) = record(&dump, "v", "type").unwrap_or_else(|| panic!("{context}: {dump}"));
                    let value = image.data_pointer(arch.width(), 0);
                    match record(&dump, symbol, "flags") {
                        Some((flags, section, offset)) => {
                            if !unmapped {
                                assert_eq!((section, offset), image.coordinate(value), "{context}");
                            }
                            publics.push(Some(flags));
                        }
                        None => publics.push(None),
                    }
                    if unmapped {
                        normalized.push(Coordinate::Absolute(usize::from(number) == image.sections.len() + 1, offset));
                    } else {
                        assert_eq!((number, offset), image.coordinate(value), "{context}");
                        normalized.push(Coordinate::Mapped);
                    }
                }
                assert!(publics[1..].iter().all(|p| *p == publics[0]), "{arch:?} {symbol}: {publics:?}");
                assert!(
                    normalized[1..].iter().all(|n| *n == normalized[0]),
                    "{arch:?} {symbol} {growth} {merge}: {normalized:?}"
                );
                inputs.remove(0);
            }
        }
    }
}

#[test]
fn edited_import_debug_records_patch_in_place() {
    if !available(&["llvm-pdbutil"]) {
        return;
    }
    let mut f = Fixture::new();
    let absolute = f.cc("absolute", ".globl absolute\nabsolute=42\n", Arch::X64);
    let import = f.imp("api", "sample.dll", Arch::X64, 0);
    for symbol in ["api", "__imp_api", "absolute"] {
        f.cache = Some(f.path(&format!("cache-{symbol}")));
        for (edit, padding) in [(0, 0), (1, 0), (2, 512)] {
            let source =
                format!("mov ${edit},%eax\n.space {padding},0x90\n.data\n.quad {symbol}\n{}", Fixture::debug(symbol));
            let entry = f.entry(Arch::X64, &source);
            let flags = ["/incremental", "--no-fork", "--threads=1", "--stats"];
            let (image, dump, log) =
                f.pdb(Linker::Bald, &format!("debug-import-{symbol}"), &[&entry, &import, &absolute], &flags);
            assert!(edit == 0 || log.contains("patch-link:"), "{symbol} {edit}: {log}");
            let expected = if symbol == "absolute" {
                (image.sections.len() as u16 + 1, 0)
            } else {
                image.coordinate(image.data_pointer(8, 0))
            };
            let (_, number, offset) = record(&dump, "v", "type").expect("no `v` record");
            assert_eq!((number, offset), expected, "{symbol} {edit}");
        }
    }
}

/// Discarded debug data must not crash a non-PDB incremental link.
#[test]
fn discarded_debug_relocations_to_missing_symbols_are_ignored() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    let entry = f.entry(Arch::X64, &Fixture::debug("entry"));
    let mut data = std::fs::read(&entry).unwrap();
    for i in 0..usize::from(u16::from_le_bytes([data[2], data[3]])) {
        let at = 20 + i * 40;
        if &data[at..at + 8] == b".debug$S" {
            let relocations = u32_at(&data, at + 24) as usize;
            data[relocations + 4..relocations + 8].copy_from_slice(&u32::MAX.to_le_bytes());
        }
    }
    std::fs::write(&entry, data).unwrap();
    f.link(Linker::Bald, "ignored-debug", &[&entry], &["/incremental"]);
}

#[test]
fn import_publics_use_merged_section_coordinates() {
    if !available(&["llvm-pdbutil"]) {
        return;
    }
    let f = Fixture::new();
    let entry = f.entry(Arch::X64, ".data\n.quad __imp_api\n");
    let import = f.imp("api", "sample.dll", Arch::X64, 0);
    let (image, dump, _) = f.pdb(Linker::Bald, "merged-public", &[&entry, &import], &["/merge:.idata=.rdata"]);
    let (rva, _) = image.directory(1);
    let iat = image.u32(rva + 16);
    let (_, number, offset) = record(&dump, "__imp_api", "flags").expect("no `__imp_api` public");
    assert_eq!((number, offset), image.coordinate(iat));
}
