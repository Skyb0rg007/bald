#![cfg(target_os = "linux")]
//! Weak definitions a dylib or bundle loader exports: the archive search
//! they leave open and the weak binds they need, classic and chained,
//! compared with ld64.lld; each bald link also matches its fresh
//! incremental twin.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_lld::Flavor;
use bald_test_support_macho::image::symbol_table;
use bald_test_support_macho::lld_pairs::Image;
use std::path::{Path, PathBuf};

const MH_BINDS_TO_WEAK: u32 = 0x10000;
const LC_DYLD_INFO_ONLY: u32 = 0x8000_0022;
const N_SECT: u8 = 0xe;

/// An arm64 dylib for macOS `version` installed as `/audit`.
pub(crate) const fn dylib_flags(version: &'static str) -> [&'static str; 10] {
    ["-arch", "arm64", "-dylib", "-platform_version", "macos", version, version, "-install_name", "/audit", "-no_uuid"]
}

/// Assemble `source` for arm64 macOS 11 into `<name>.o`.
pub(crate) fn arm64(t: &AsmLinks, name: &str, source: &str) -> String {
    t.obj_for(name, "arm64-apple-macos11", &[], source)
}

/// A TAPI v4 stub at `file` installed as `install`, exporting `symbols`
/// and `weak` symbols, with `extra` after its install name.
pub(crate) fn stub(t: &AsmLinks, file: &str, install: &str, symbols: &[&str], weak: &[&str], extra: &str) -> String {
    let path = t.path(file);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let mut text = format!("--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\ninstall-name: {install}\n{extra}");
    if !symbols.is_empty() || !weak.is_empty() {
        text += "exports:\n  - targets: [ arm64-macos ]\n";
        for (key, names) in [("symbols", symbols), ("weak-symbols", weak)] {
            if !names.is_empty() {
                text += &format!("    {key}: [ {} ]\n", names.join(", "));
            }
        }
    }
    std::fs::write(&path, text + "...\n").unwrap();
    path.display().to_string()
}

/// ld64.lld links `args` into `reference`, requiring `success`.
pub(crate) fn reference(t: &AsmLinks, args: &[&str], success: bool) -> PathBuf {
    let [lld, _] = t.lld_pair(Flavor::Ld64Lld);
    let output = t.link_to(&lld, "reference", args, false);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.success(), success, "ld64.lld {args:?}:\n{stderr}");
    t.path("reference")
}

/// bald as ld64.lld links `args` warm into `out` and fresh, requiring
/// `success`; the warm link's stderr.
pub(crate) fn compare(t: &AsmLinks, args: &[&str], success: bool) -> String {
    t.incremental_pair(&t.bald("ld64.lld"), args, success)
}

/// Both images, ld64.lld's first.
fn both(t: &AsmLinks, args: &[&str]) -> [PathBuf; 2] {
    let reference = reference(t, args, true);
    compare(t, args, true);
    [reference, t.path("out")]
}

fn defines(image: &Path, name: &str) -> bool {
    let data = std::fs::read(image).unwrap();
    symbol_table(&data).iter().find(|symbol| symbol.name == name).unwrap().n_type & N_SECT == N_SECT
}

/// The image binds `_foo` weakly: `MH_BINDS_TO_WEAK`, and a weak-bind
/// entry (macOS 11) or the weak-lookup ordinal (chained fixups, 13).
fn binds_weakly(t: &AsmLinks, image: &Path, version: &str, weak: bool) {
    let header = Image::read(image);
    assert_eq!(header.header_flags() & MH_BINDS_TO_WEAK != 0, weak, "{}", image.display());
    let path = image.display().to_string();
    if version == "11" {
        let dump = t.tool("llvm-objdump", &["--macho", "--weak-bind", &path]);
        assert_eq!(dump.contains("_foo"), weak, "{path}:\n{dump}");
    } else {
        let dump = t.tool("llvm-objdump", &["--macho", "--chained-fixups", &path]);
        assert_eq!(dump.contains("lib_ordinal = -3"), weak, "{path}:\n{dump}");
    }
}

/// A weak-only dylib export leaves the archive search open, so the
/// archive member defines `_foo`; a strong export is imported instead.
#[test]
fn weak_dylib_definitions_keep_archives_searched() {
    let Some(t) = AsmLinks::ready(&["clang", "llvm-ar"], false) else { return };
    let main = arm64(&t, "main", ".data\n.globl _root\n_root: .quad _foo\n");
    let member = arm64(&t, "member", ".text\n.globl _foo\n_foo: ret\n");
    t.tool("llvm-ar", &["rcs", "liba.a", &member]);
    for strong in [false, true, false] {
        let (symbols, weak): (&[&str], &[&str]) = if strong { (&["_foo"], &[]) } else { (&[], &["_foo"]) };
        let provider = stub(&t, "weak.tbd", "/weak", symbols, weak, "");
        let args = [&dylib_flags("11")[..], &[main.as_str(), provider.as_str(), "liba.a"]].concat();
        for image in both(&t, &args) {
            assert_eq!(defines(&image, "_foo"), !strong, "strong={strong} {}", image.display());
        }
    }
}

/// An imported weak definition binds weakly and never rebases, also after
/// an edit adds a direct pointer beside the existing GOT slot and after the
/// provider's export turns strong and back.
#[test]
fn imported_weak_definitions_bind_weakly() {
    let Some(t) = AsmLinks::ready(&["clang", "llvm-objdump"], false) else { return };
    let source = ".text\n.globl _root\n_root: adrp x0,_foo@GOTPAGE\nldr x0,[x0,_foo@GOTPAGEOFF]\nret\n\
                  .data\n.globl _pointer\n_pointer: .quad _foo\n";
    for version in ["11", "13"] {
        let flags = dylib_flags(version);
        for (step, weak) in [true, true, false, true].into_iter().enumerate() {
            let main = arm64(&t, "main", if step > 0 { source } else { source.split(".data").next().unwrap() });
            let (symbols, exported): (&[&str], &[&str]) = if weak { (&[], &["_foo"]) } else { (&["_foo"], &[]) };
            let provider = stub(&t, "weak.tbd", "/weak", symbols, exported, "");
            let args = [&flags[..], &[main.as_str(), provider.as_str()]].concat();
            for image in both(&t, &args) {
                binds_weakly(&t, &image, version, weak);
                if version == "11" {
                    let header = Image::read(&image);
                    let dyld = header.commands(LC_DYLD_INFO_ONLY)[0];
                    let rebase = u32::from_le_bytes(dyld[12..16].try_into().unwrap());
                    assert_eq!(rebase, 0, "{}: imported weak pointers must not rebase", image.display());
                }
            }
        }
    }
}

/// A bundle binds its loader's weak definition weakly, through a GOT slot
/// and a direct pointer, and refreshes when the definition turns strong.
#[test]
fn bundle_loader_weak_definitions_bind_and_refresh() {
    let Some(t) = AsmLinks::ready(&["clang", "llvm-objdump"], false) else { return };
    let got = ".text\n.globl _root\n_root: adrp x0,_foo@GOTPAGE\nldr x0,[x0,_foo@GOTPAGEOFF]\nret\n";
    let [lld, _] = t.lld_pair(Flavor::Ld64Lld);
    let loader = t.path("loader").display().to_string();
    for version in ["11", "13"] {
        let platform = ["-arch", "arm64", "-platform_version", "macos", version, version, "-no_uuid"];
        for (direct, weak) in [(false, true), (true, true), (true, false), (true, true)] {
            let marker = if weak { ".weak_definition _foo\n" } else { "" };
            let provider =
                arm64(&t, "loader", &format!(".text\n.globl _main\n_main: ret\n.globl _foo\n{marker}_foo: ret\n"));
            t.link_to_ok(&lld, "loader", &[&platform[..], &["-export_dynamic", provider.as_str()]].concat(), false);
            let pointer = if direct { ".data\n.globl _pointer\n_pointer: .quad _foo\n" } else { "" };
            let bundle = arm64(&t, "bundle", &format!("{got}{pointer}"));
            let args = [&platform[..], &["-bundle", "-bundle_loader", loader.as_str(), bundle.as_str()]].concat();
            for image in both(&t, &args) {
                binds_weakly(&t, &image, version, weak);
            }
        }
    }
}
