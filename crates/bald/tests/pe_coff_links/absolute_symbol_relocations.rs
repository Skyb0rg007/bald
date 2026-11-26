//! Absolute symbols and section-index fields in final images and PDBs.

use crate::lld_link_fixture::ARCHES;
use crate::lld_link_fixture::Arch;
use crate::lld_link_fixture::Fixture;
use crate::lld_link_fixture::Image;
use crate::lld_link_fixture::Linker;
use crate::lld_link_fixture::available;
use crate::lld_link_fixture::u32_at;
use std::path::Path;
use std::path::PathBuf;

fn u16_at(bytes: &[u8], at: usize) -> usize {
    usize::from(u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap()))
}

/// A single-threaded, in-process bald link without default libraries.
pub(crate) fn bald(f: &Fixture, name: &str, inputs: &[&Path], flags: &[&str]) -> Image {
    bald_threads(f, name, inputs, flags, 1)
}

pub(crate) fn bald_threads(f: &Fixture, name: &str, inputs: &[&Path], flags: &[&str], threads: usize) -> Image {
    let threads = format!("--threads={threads}");
    let mut all = vec!["--no-fork", threads.as_str(), "/nodefaultlib"];
    all.extend_from_slice(flags);
    f.link(Linker::Bald, name, inputs, &all).0
}

pub(crate) fn bald_fails(f: &Fixture, name: &str, inputs: &[&Path], flags: &[&str], threads: usize) -> String {
    let threads = format!("--threads={threads}");
    let mut all = vec!["--no-fork", threads.as_str(), "/nodefaultlib"];
    all.extend_from_slice(flags);
    f.link_fails(Linker::Bald, name, inputs, &all)
}

/// The object's bytes and the file offset of its section `name`'s data.
fn raw_section(object: &Path, name: &[u8]) -> (Vec<u8>, usize) {
    let data = std::fs::read(object).unwrap();
    (0..u16_at(&data, 2))
        .map(|index| 20 + 40 * index)
        .find(|&at| data[at..at + 8].split(|&b| b == 0).next() == Some(name))
        .map(|at| {
            let offset = u32_at(&data, at + 20) as usize;
            (data, offset)
        })
        .unwrap_or_else(|| panic!("no section {}", String::from_utf8_lossy(name)))
}

fn sentinel(image: &Image, width: usize) -> usize {
    u16_at(image.section(b".data"), width)
}

#[test]
fn absolute_section_sentinel_includes_generated_relocations() {
    if !available(&[]) {
        return;
    }
    let mut f = Fixture::new();
    for arch in ARCHES {
        let prefix = arch.prefix();
        let object = f.cc(
            &format!("sentinel-{}", arch.name()),
            &format!(
                ".text\n.globl {prefix}entry\n{prefix}entry:ret\n.data\n{} {prefix}entry\n.secidx absolute\n",
                arch.word()
            ),
            arch,
        );
        let absolute = f.cc(&format!("absolute-{}", arch.name()), ".globl absolute\n.set absolute,42\n", arch);
        let mut variants: Vec<&[&str]> = vec![&[], &["/build-id"], &["/incremental"]];
        if arch != Arch::Arm64 {
            variants.push(&["/fixed"]);
        }
        for flags in variants {
            let image = bald(&f, "sentinel", &[&object, &absolute], flags);
            assert_eq!(sentinel(&image, arch.width()), image.sections.len() + 1, "{arch:?} {flags:?}");
        }
        if arch == Arch::X64 {
            let large = f.cc("large", ".section .blob,\"dr\"\n.space 8388608\n", arch);
            let image = bald_threads(&f, "large", &[&object, &absolute, &large], &[], 8);
            assert_eq!(sentinel(&image, 8), image.sections.len() + 1, "threaded");
        }
        f.cache = Some(f.path("cached-sentinel.exe.cache"));
        for pass in 0..2 {
            let image = bald(&f, "cached-sentinel", &[&object, &absolute], &["/incremental"]);
            assert_eq!(sentinel(&image, arch.width()), image.sections.len() + 1, "{arch:?} cached pass {pass}");
        }
        f.cache = None;
    }
}

#[test]
fn arm64_relative_relocation_accepts_absolute_targets() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    let object = f.cc("relative", ".text\n.globl entry\nentry:ret\n.data\n.long absolute-.\n", Arch::Arm64);
    let absolute = f.cc("absolute", ".globl absolute\n.set absolute,42\n", Arch::Arm64);
    for flags in [&[][..], &["/incremental"]] {
        let image = bald(&f, "relative", &[&object, &absolute], flags);
        let site = u64::from(image.find(b".data").unwrap().rva);
        assert_eq!(
            u64::from(u32_at(image.section(b".data"), 0)),
            42u64.wrapping_sub(image.base).wrapping_sub(site) & 0xffff_ffff,
            "{flags:?}"
        );
    }
}

/// The same root resolver must select and address a code import.
#[test]
fn entry_accepts_absolute_symbols_and_import_thunks() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    for arch in ARCHES {
        let prefix = arch.prefix();
        let object = f.cc(
            &format!("entry-{}", arch.name()),
            &format!(".text\nret\n.globl {prefix}entry\n.set {prefix}entry,0x10001000\n"),
            arch,
        );
        let image = bald(&f, "entry", &[&object], &["/base:0x10000000"]);
        assert_eq!(image.entry, 0x1000, "{arch:?}");
        let provider = f.cc(
            &format!("provider-{}", arch.name()),
            &format!(".text\n.globl {prefix}entry\n{prefix}entry:ret\n"),
            arch,
        );
        let output = f
            .command(Linker::Lld)
            .args(["/dll", "/noentry", "/nodefaultlib", "/safeseh:no", "/export:entry", "/out:provider.dll"])
            .arg("/implib:provider.lib")
            .arg(&provider)
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        let machine = match arch {
            Arch::X64 => "/machine:x64",
            Arch::I386 => "/machine:x86",
            Arch::Arm64 => "/machine:arm64",
        };
        let image = bald(&f, "import-entry", &[&f.path("provider.lib")], &[machine]);
        assert_eq!(image.entry, image.find(b".text").unwrap().rva, "{arch:?}");
    }
}

#[test]
fn section_addends_wrap_as_unsigned_sixteen_bit_fields() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    for arch in ARCHES {
        let prefix = arch.prefix();
        let object = f.cc(
            &format!("section-{}", arch.name()),
            &format!(".text\n.globl {prefix}entry\n{prefix}entry:ret\n.data\n.secidx {prefix}entry\n"),
            arch,
        );
        for addend in [0x8000usize, 0xffff, 0x7fff] {
            let (mut data, at) = raw_section(&object, b".data");
            data[at..at + 2].copy_from_slice(&(addend as u16).to_le_bytes());
            std::fs::write(&object, data).unwrap();
            let image = bald(&f, "section", &[&object], &[]);
            let text = image.sections.iter().position(|s| s.name == b".text").unwrap() + 1;
            assert_eq!(u16_at(image.section(b".data"), 0), (text + addend) & 0xffff, "{arch:?} {addend:#x}");
        }
    }
}

#[test]
fn pdb_section_relative_addends_wrap_at_thirty_two_bits() {
    if !available(&["llvm-pdbutil"]) {
        return;
    }
    let f = Fixture::new();
    for arch in ARCHES {
        let prefix = arch.prefix();
        let object = f.cc(
            &format!("debug-{}", arch.name()),
            &format!(
                ".text\n.globl {prefix}entry\n{prefix}entry:ret\n.section .debug$S,\"dr\"\n.long 4\n.long 0xf1,16\n\
                 .short 14,0x110d\n.long 0x74\n.secrel32 {prefix}entry\n.secidx {prefix}entry\n.asciz \"x\"\n"
            ),
            arch,
        );
        let (mut data, at) = raw_section(&object, b".debug$S");
        data[at + 20..at + 24].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
        data[at + 24..at + 26].copy_from_slice(&0x8000u16.to_le_bytes());
        std::fs::write(&object, data).unwrap();
        let (_, dump, _) = f.pdb(Linker::Bald, "debug", &[&object], &["--no-fork", "--threads=1", "/nodefaultlib"]);
        assert!(dump.contains("addr = 32769:4294967295"), "{arch:?}: {dump}");
    }
}

fn export_rva(image: &Image) -> u32 {
    let table = image.directory(0).0;
    image.u32(image.u32(table + 28))
}

/// The exact absolute wins over the C++ name, including the largest
/// representable export RVA. PE32+ must not wrap it.
#[test]
fn exact_absolute_export_precedes_cpp_mangling() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    let exports = |name: &str, absolute: u64| -> PathBuf {
        f.cc(
            name,
            &format!(".text\n.globl entry\nentry:ret\n.globl \"?foo@@YAHXZ\"\n\"?foo@@YAHXZ\":ret\n.globl foo\n.set foo,{absolute}\n"),
            Arch::X64,
        )
    };
    for (base, absolute) in [(0x1000_0000u64, 0x1000_002au64), (0, 0xffff_ffff)] {
        let object = exports("exports", absolute);
        let base_flag = format!("/base:{base:#x}");
        let flags = ["/export:foo", base_flag.as_str()];
        let image = bald(&f, "exports", &[&object], &flags);
        let reference = f.link(Linker::Lld, "reference", &[&object], &["/nodefaultlib", flags[0], flags[1]]).0;
        assert_eq!(u64::from(export_rva(&reference)), absolute - base, "lld {base:#x}");
        assert_eq!(export_rva(&image), export_rva(&reference), "{base:#x}");
    }
    let object = exports("underflow", 42);
    let error = bald_fails(&f, "underflow", &[&object], &["/export:foo"], 1);
    assert!(error.contains("foo") && error.contains("32-bit RVA"), "{error}");
}
