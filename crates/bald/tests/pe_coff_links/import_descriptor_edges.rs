//! Import descriptors written by hand beside short imports: alignment,
//! terminators, debug directories and split lookup words, against lld-link
//! and GNU ld; and section coordinates and names of short imports.

use crate::lld_link_fixture::ARCHES;
use crate::lld_link_fixture::Arch;
use crate::lld_link_fixture::Fixture;
use crate::lld_link_fixture::Image;
use crate::lld_link_fixture::LINKERS;
use crate::lld_link_fixture::Linker;
use crate::lld_link_fixture::available;
use crate::lld_link_fixture::le;
use crate::lld_link_fixture::u32_at;
use bald_test_support_pe::pe::reference_mingw_ld;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;

/// Options for [`traditional`].
#[derive(Clone, Copy)]
struct Descriptor {
    /// Whether the object supplies the null descriptor.
    null: bool,
    /// Whether the descriptor's label is global.
    external: bool,
    /// Whether `.idata$2` is marked as code.
    code: bool,
    /// The lookup and address tables' alignment, as a power of two.
    align: u32,
    /// How many descriptors name the same tables.
    count: usize,
}

const DESCRIPTOR: Descriptor = Descriptor { null: true, external: true, code: false, align: 3, count: 1 };

/// A hand-written import descriptor for `old.dll` importing ordinal 1.
fn traditional(f: &Fixture, arch: Arch, d: Descriptor) -> PathBuf {
    let ordinal = if arch == Arch::I386 { "0x80000001" } else { "0x8000000000000001" };
    let Descriptor { null, external, code, align, count } = d;
    let word = arch.word();
    let mut source = format!(".section .idata$2,\"{}\"\n.p2align 2\n", if code { "xr" } else { "dw" });
    if external {
        source += ".globl head\nhead:\n";
    }
    source += &".rva ilt\n.long 0,0\n.rva dllname\n.rva iat\n".repeat(count);
    if null {
        source += ".section .idata$3,\"dw\"\n.p2align 2\n.space 20\n";
    }
    source += &format!(
        ".section .idata$4,\"dw\"\n.p2align {align}\nilt:{word} {ordinal},0\n\
         .section .idata$5,\"dw\"\n.p2align {align}\niat:{word} {ordinal},0\n\
         .section .idata$7,\"dr\"\ndllname:.asciz \"old.dll\"\n"
    );
    f.cc(&format!("trad-{null}-{external}-{}-{code}-{align}-{count}", arch.name()), &source, arch)
}

/// Each import descriptor's lookup table, name and address table RVAs.
fn descriptors(image: &Image) -> Vec<(u32, u32, u32)> {
    let (rva, _) = image.directory(1);
    (0..image.imports() as u32)
        .map(|i| {
            let descriptor = image.bytes(rva + i * 20, 20);
            (u32_at(descriptor, 0), u32_at(descriptor, 12), u32_at(descriptor, 16))
        })
        .collect()
}

/// Ordinal 1 and the terminator, as a lookup table of `width`-byte entries.
fn ordinal_one(width: usize) -> Vec<u8> {
    let entry = (1u64 << (8 * width - 1)) | 1;
    [&entry.to_le_bytes()[..width], &vec![0; width]].concat()
}

/// The descriptor directory holds `count` descriptors and its terminator.
fn assert_terminated(image: &Image, count: usize, exact: bool, context: &str) {
    let (directory, size) = image.directory(1);
    if exact {
        assert_eq!(size as usize, 20 * (count + 1), "{context}");
    } else {
        assert!(size as usize >= 20 * (count + 1), "{context}");
    }
    assert!(image.bytes(directory + 20 * count as u32, 20).iter().all(|&b| b == 0), "{context}");
}

#[test]
fn import_insertions_preserve_descriptor_and_table_alignment() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    for arch in ARCHES {
        let width = arch.width();
        for (null, mixed) in [(false, false), (true, false), (true, true), (false, true)] {
            for align in [2, 3, 5] {
                let entry = f.entry(arch, &if mixed { format!(".data\n{} api\n", arch.word()) } else { String::new() });
                let mut inputs = vec![entry, traditional(&f, arch, Descriptor { null, align, ..DESCRIPTOR })];
                if mixed {
                    inputs.push(f.imp("api", "sample.dll", arch, 0));
                }
                for linker in LINKERS {
                    for debug in [false, true] {
                        let context =
                            format!("{arch:?} null={null} mixed={mixed} align={align} {linker:?} debug={debug}");
                        let flags: &[&str] = if debug { &["/debug:full"] } else { &[] };
                        let (image, _) = f.link(linker, "alignment", &inputs, flags);
                        let imports = descriptors(&image);
                        assert_eq!(imports.len(), 1 + usize::from(mixed), "{context}");
                        let old = |name: u32| image.bytes(name, 8) == b"old.dll\0";
                        assert_eq!(imports.iter().filter(|(_, name, _)| old(*name)).count(), 1, "{context}");
                        assert_terminated(&image, imports.len(), true, &context);
                        if debug {
                            let (rva, size) = image.directory(6);
                            assert!(size >= 28, "{context}");
                            let codeview: Vec<_> = (0..size / 28)
                                .map(|i| image.bytes(rva + i * 28, 28))
                                .filter(|entry| u32_at(entry, 12) == 2)
                                .collect();
                            assert_eq!(codeview.len(), 1, "{context}");
                            assert_eq!(image.bytes(u32_at(codeview[0], 20), 4), b"RSDS", "{context}");
                        }
                        for &(ilt, name, iat) in &imports {
                            let required = if old(name) { 1 << align } else { width as u32 };
                            assert_eq!((ilt % required, iat % required), (0, 0), "{context}");
                            if old(name) {
                                assert_eq!(image.bytes(ilt, 2 * width), ordinal_one(width), "{context}");
                                assert_eq!(image.bytes(iat, 2 * width), ordinal_one(width), "{context}");
                            }
                        }
                    }
                }
            }
        }
    }
}

/// The reference GNU ld when it has the `emulations`, or a `skipping:` line.
fn gnu_ld(emulations: &[&str]) -> Option<PathBuf> {
    let Some(gnu) = reference_mingw_ld() else {
        eprintln!("skipping: no MinGW GNU ld");
        return None;
    };
    let version = Command::new(&gnu).arg("-V").output().unwrap();
    let listed = String::from_utf8_lossy(&version.stdout).into_owned();
    if !emulations.iter().all(|emulation| listed.split_whitespace().any(|word| word == *emulation)) {
        eprintln!("skipping: {} lacks {emulations:?}", gnu.display());
        return None;
    }
    Some(gnu)
}

/// A GNU-mode link by bald or the reference GNU ld.
fn gnu_link(f: &Fixture, gnu: Option<&Path>, emulation: &str, entry: &str, inputs: &[&PathBuf]) -> Image {
    let out = f.path("gnu.exe");
    let mut command = match gnu {
        Some(gnu) => Command::new(gnu),
        None => {
            let mut command = Command::new(bald_test_support_base::bald_executable());
            command.args(["--no-fork", "--personality=gnu"]).env("BALD_CACHE", "0");
            command
        }
    };
    let output = command
        .current_dir(f.path(""))
        .args(["-m", emulation, "-e", entry, "-o"])
        .arg(&out)
        .args(inputs)
        .output()
        .unwrap();
    assert!(output.status.success(), "{gnu:?}: {}", String::from_utf8_lossy(&output.stderr));
    Image::read(&out)
}

/// GNU ld aligns hand-written lookup and address tables to at least the
/// pointer width; lld-link keeps the input alignment and an exact directory.
#[test]
fn traditional_table_alignment_follows_the_frontend() {
    if !available(&[]) {
        return;
    }
    let Some(gnu) = gnu_ld(&["i386pe", "i386pep"]) else { return };
    let f = Fixture::new();
    for arch in [Arch::X64, Arch::I386] {
        let width = arch.width();
        let (emulation, entry_name) = if arch == Arch::I386 { ("i386pe", "_entry") } else { ("i386pep", "entry") };
        let entry = f.entry(arch, "");
        for null in [false, true] {
            for align in [2, 3, 5] {
                let native = traditional(&f, arch, Descriptor { null, align, count: 2, ..DESCRIPTOR });
                for gnu_mode in [false, true] {
                    for reference in [false, true] {
                        let context =
                            format!("{arch:?} null={null} align={align} gnu={gnu_mode} reference={reference}");
                        let image = if gnu_mode {
                            gnu_link(&f, reference.then_some(gnu.as_path()), emulation, entry_name, &[&entry, &native])
                        } else {
                            let linker = if reference { Linker::Lld } else { Linker::Bald };
                            f.link(linker, "msvc-alignment", &[&entry, &native], &[]).0
                        };
                        let imports = descriptors(&image);
                        assert_eq!(imports.len(), 2, "{context}");
                        assert_terminated(&image, 2, !gnu_mode, &context);
                        let required = if gnu_mode { (1 << align).max(width as u32) } else { 1 << align };
                        for (ilt, name, iat) in imports {
                            assert_eq!(image.bytes(name, 8), b"old.dll\0", "{context}");
                            assert_eq!((ilt % required, iat % required), (0, 0), "{context}");
                            assert_eq!(image.bytes(ilt, 2 * width), ordinal_one(width), "{context}");
                            assert_eq!(image.bytes(iat, 2 * width), ordinal_one(width), "{context}");
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn split_lookup_words_from_separate_objects_stay_adjacent() {
    if !available(&[]) {
        return;
    }
    let Some(gnu) = gnu_ld(&["i386pep"]) else { return };
    let f = Fixture::new();
    let entry = f.entry(Arch::X64, "");
    for null in [false, true] {
        let null_descriptor = if null { ".section .idata$3,\"dw\"\n.p2align 2\n.space 20\n" } else { "" };
        let header = f.cc(
            &format!("split-header-{null}"),
            &format!(
                ".section .idata$2,\"dw\"\n.p2align 2\n.rva split_ilt\n.long 0,0\n.rva split_name\n.rva split_iat\n\
                 {null_descriptor}.section .idata$7,\"dr\"\nsplit_name:.asciz \"split.dll\"\n"
            ),
            Arch::X64,
        );
        let mut inputs = vec![entry.clone(), header];
        for (i, word) in [1u32, 0x8000_0000, 0, 0].iter().enumerate() {
            let label =
                |table: &str| if i == 0 { format!(".globl split_{table}\nsplit_{table}:\n") } else { String::new() };
            let source = format!(
                ".section .idata$4,\"dw\"\n.p2align 2\n{}.long {word}\n.section .idata$5,\"dw\"\n.p2align 2\n{}.long {word}\n",
                label("ilt"),
                label("iat")
            );
            inputs.push(f.cc(&format!("split-part-{i}"), &source, Arch::X64));
        }
        let inputs: Vec<&PathBuf> = inputs.iter().collect();
        for gnu_mode in [false, true] {
            for reference in [false, true] {
                let context = format!("null={null} gnu={gnu_mode} reference={reference}");
                let image = if gnu_mode {
                    gnu_link(&f, reference.then_some(gnu.as_path()), "i386pep", "entry", &inputs)
                } else {
                    f.link(if reference { Linker::Lld } else { Linker::Bald }, "split-msvc", &inputs, &[]).0
                };
                let imports = descriptors(&image);
                assert_eq!(imports.len(), 1, "{context}");
                let (ilt, name, iat) = imports[0];
                assert_eq!(image.bytes(name, 10), b"split.dll\0", "{context}");
                assert_eq!(image.bytes(ilt, 16), ordinal_one(8), "{context}");
                assert_eq!(image.bytes(iat, 16), ordinal_one(8), "{context}");
            }
        }
    }
}

#[test]
fn traditional_descriptors_may_be_local_or_in_code() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    let entry = f.entry(Arch::X64, "");
    let local = traditional(&f, Arch::X64, Descriptor { external: false, ..DESCRIPTOR });
    for linker in LINKERS {
        assert_eq!(f.link(linker, "local-descriptor", &[&entry, &local], &[]).0.imports(), 1, "{linker:?}");
    }
    let code = traditional(&f, Arch::X64, Descriptor { null: false, code: true, ..DESCRIPTOR });
    assert_eq!(f.link(Linker::Bald, "traditional-code", &[&entry, &code], &[]).0.imports(), 1);
}

#[test]
fn section_relative_import_relocations_use_image_coordinates() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    for arch in ARCHES {
        let width = arch.width();
        let entry = f.entry(
            arch,
            &format!(
                ".data\n.secrel32 api\n.secidx api\n.secrel32 __imp_api\n.secidx __imp_api\n{} api,__imp_api\n",
                arch.word()
            ),
        );
        let (image, _) = f.link(Linker::Bald, arch.name(), &[&entry, &f.imp("api", "sample.dll", arch, 0)], &[]);
        let data = image.section(b".data");
        for (field, at) in [(0, 12), (6, 12 + width)] {
            let rva = (le(&data[at..at + width]) - image.base) as u32;
            let index = u16::from_le_bytes(data[field + 4..field + 6].try_into().unwrap());
            assert_eq!((index, u32_at(data, field)), image.coordinate(rva), "{arch:?} {field}");
        }
    }
}

#[test]
fn import_names_may_start_with_the_imp_prefix() {
    if !available(&["llvm-pdbutil"]) {
        return;
    }
    let f = Fixture::new();
    let entry = f.entry(Arch::X64, ".data\n.quad __imp_api\n");
    let import = f.imp("__imp_api", "sample.dll", Arch::X64, 0);
    for linker in LINKERS {
        let (image, _) = f.link(linker, "prefix", &[&entry, &import], &[]);
        assert_eq!(image.bytes(image.data_pointer(8, 0), 2), b"\xff\x25", "{linker:?}");
        let (_, dump, _) = f.pdb(linker, "prefix-debug", &[&entry, &import], &[]);
        assert!(dump.contains("`__imp_api`") && dump.contains("`__imp___imp_api`"), "{linker:?}: {dump}");
    }
}
