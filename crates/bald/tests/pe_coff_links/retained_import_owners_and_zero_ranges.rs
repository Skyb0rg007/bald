//! Retained (`/incremental`) lld-link-mode links keep import tables, zero
//! storage merged into code and CodeView debug paths equal to the reference
//! lld-link's and to fresh links, across edits.

use crate::lld_link_fixture::ARCHES;
use crate::lld_link_fixture::Arch;
use crate::lld_link_fixture::Fixture;
use crate::lld_link_fixture::Image;
use crate::lld_link_fixture::LINKERS;
use crate::lld_link_fixture::Linker;
use crate::lld_link_fixture::available;
use crate::lld_link_fixture::le;
use crate::lld_link_fixture::u32_at;
use std::collections::BTreeMap;
use std::path::PathBuf;

/// A hand-written import descriptor for `old.dll` importing ordinal 1.
fn traditional(f: &Fixture, arch: Arch) -> PathBuf {
    let (word, ordinal) = if arch == Arch::I386 { (".long", "0x80000001") } else { (".quad", "0x8000000000000001") };
    f.cc(
        &format!("trad-{}", arch.name()),
        &format!(
            ".section .idata$2,\"dw\"\n.p2align 2\n.globl head\nhead:\n.rva ilt\n.long 0,0\n.rva dllname\n.rva iat\n\
             .section .idata$3,\"dw\"\n.p2align 2\n.space 20\n\
             .section .idata$4,\"dw\"\n.p2align 3\nilt:{word} {ordinal},0\n\
             .section .idata$5,\"dw\"\n.p2align 3\niat:{word} {ordinal},0\n\
             .section .idata$7,\"dr\"\ndllname:.asciz \"old.dll\"\n"
        ),
        arch,
    )
}

#[derive(Debug, PartialEq, Eq)]
enum Import {
    Ordinal(u64),
    Name(Vec<u8>),
}

fn string(image: &Image, rva: u32) -> Vec<u8> {
    let start = image.at(rva);
    image.data[start..].split(|&b| b == 0).next().unwrap().to_vec()
}

/// Each descriptor's DLL and its imports; the lookup and address tables
/// agree on disk, are aligned and terminated.
fn walk(image: &Image, width: usize) -> BTreeMap<Vec<u8>, Vec<Import>> {
    let mut result = BTreeMap::new();
    let (directory, _) = image.directory(1);
    for index in 0.. {
        let descriptor = image.bytes(directory + index * 20, 20);
        if descriptor.iter().all(|&b| b == 0) {
            break;
        }
        assert!(index < 64, "unterminated import directory");
        let (ilt, name, iat) = (u32_at(descriptor, 0), u32_at(descriptor, 12), u32_at(descriptor, 16));
        let dll = string(image, name);
        assert_eq!(ilt as usize % width, 0);
        assert_eq!(iat as usize % width, 0);
        let mut imports = Vec::new();
        for i in 0..=32 {
            assert!(i < 32, "unterminated import thunks");
            let at = (i * width) as u32;
            let lookup = le(image.bytes(ilt + at, width));
            assert_eq!(lookup, le(image.bytes(iat + at, width)));
            if lookup == 0 {
                break;
            }
            if lookup >> (width * 8 - 1) != 0 {
                imports.push(Import::Ordinal(lookup & 0xffff));
            } else {
                assert_eq!(lookup % 2, 0);
                imports.push(Import::Name(string(image, lookup as u32 + 2)));
            }
        }
        assert!(result.insert(dll, imports).is_none(), "repeated DLL");
    }
    result
}

/// bald's retained link, then its fresh twin.
fn warm_and_fresh(f: &mut Fixture, name: &str, inputs: &[&PathBuf], flags: &[&str]) -> [Image; 2] {
    f.cache = Some(f.path("cache"));
    let warm =
        f.link(Linker::Bald, &format!("{name}-warm"), inputs, &[&["/incremental", "--stats"][..], flags].concat()).0;
    f.cache = None;
    [warm, f.link(Linker::Bald, &format!("{name}-fresh"), inputs, flags).0]
}

#[test]
fn retained_imports_track_owner_edits_beside_a_traditional_descriptor() {
    if !available(&[]) {
        return;
    }
    let mut f = Fixture::new();
    for arch in ARCHES {
        let prefix = arch.prefix();
        for names in [&["api"][..], &["api", "other"], &["other"], &["api"]] {
            let extra: String = names.iter().map(|name| format!("{} {prefix}{name}\n", arch.word())).collect();
            let entry = f.entry(arch, &format!(".data\n{extra}"));
            let libraries: Vec<PathBuf> =
                names.iter().map(|name| f.imp(&format!("{prefix}{name}"), &format!("{name}.dll"), arch, 0)).collect();
            let traditional = traditional(&f, arch);
            let mut inputs = vec![&entry, &traditional];
            inputs.extend(&libraries);
            for merge in [&[][..], &["/merge:.idata=.text"]] {
                let mut reference: Vec<&PathBuf> = vec![&entry];
                reference.extend(&libraries);
                let (expected, _) = f.link(Linker::Lld, "imports-ref", &reference, merge);
                let mut expected = walk(&expected, arch.width());
                expected.insert(b"old.dll".to_vec(), vec![Import::Ordinal(1)]);
                let [warm, fresh] = warm_and_fresh(&mut f, "imports", &inputs, merge);
                assert_eq!(walk(&warm, arch.width()), expected, "{arch:?} {names:?} {merge:?}");
                assert_eq!(walk(&warm, arch.width()), walk(&fresh, arch.width()));
            }
        }
    }
}

#[test]
fn zero_ranges_survive_merge_alignment_and_retained_growth() {
    if !available(&["llvm-pdbutil"]) {
        return;
    }
    let mut f = Fixture::new();
    for arch in ARCHES {
        let width = arch.width();
        for size in [8, 129, 1, 4097, 8] {
            for common in [false, true] {
                let storage = if common {
                    format!(".comm zero,{size},5\n")
                } else {
                    format!(".bss\n.p2align 5\n.globl zero\nzero:.space {size}\n")
                };
                let entry = f.entry(arch, &format!(".data\n{} zero\n{storage}", arch.word()));
                for flags in [&["/merge:.bss=.text"][..], &["/merge:.bss=.extra", "/merge:.extra=.text"]] {
                    let (expected, _) = f.link(Linker::Lld, "zero-ref", &[&entry], flags);
                    let [warm, fresh] = warm_and_fresh(&mut f, "zero", &[&entry], flags);
                    for image in [expected, warm, fresh] {
                        let address = (le(&image.section(b".data")[..width]) - image.base) as u32;
                        assert_eq!(address % 32, 0);
                        let section = image
                            .sections
                            .iter()
                            .find(|s| s.rva <= address && address < s.rva + s.size)
                            .expect("zero storage is not mapped");
                        let within = address - section.rva;
                        let stored = (section.raw.saturating_sub(within) as usize).min(size);
                        let at = (section.offset + within) as usize;
                        assert!(
                            image.data[at..at + stored].iter().all(|&b| b == 0),
                            "{arch:?} {size} {common} {flags:?}"
                        );
                        let ret: &[u8] = if arch == Arch::Arm64 { &[0xc0, 0x03, 0x5f, 0xd6] } else { &[0xc3] };
                        assert_eq!(image.bytes(image.entry, ret.len()), ret);
                    }
                }
            }
        }
    }
    for arch in ARCHES {
        debug_path_survives_merged_rdata(&f, arch);
    }
}

/// One RSDS CodeView record, mapped and on disk, naming the PDB's full path.
fn debug_path_survives_merged_rdata(f: &Fixture, arch: Arch) {
    let entry = f.entry(arch, "");
    for name in ["short.pdb".to_owned(), format!("目录-{}.pdb", "long-".repeat(30)), "short.pdb".to_owned()] {
        let pdb = f.path(&name);
        let pdb_flag = format!("/pdb:{}", pdb.display());
        for linker in LINKERS {
            let (image, _) =
                f.link(linker, "debug-path", &[&entry], &["/debug:full", &pdb_flag, "/merge:.rdata=.text"]);
            let (rva, size) = image.directory(6);
            assert_eq!(size % 28, 0);
            let mut codeviews = 0;
            for at in (0..size).step_by(28) {
                let record = image.bytes(rva + at, 28);
                if u32_at(record, 12) != 2 {
                    continue;
                }
                let (count, address, offset) = (u32_at(record, 16), u32_at(record, 20), u32_at(record, 24));
                let payload = image.bytes(address, count as usize);
                assert_eq!(payload, &image.data[offset as usize..(offset + count) as usize]);
                assert_eq!(&payload[..4], b"RSDS");
                assert_eq!(&payload[24..], format!("{}\0", pdb.display()).as_bytes(), "{linker:?} {arch:?}");
                codeviews += 1;
            }
            assert_eq!(codeviews, 1, "{linker:?} {arch:?}");
            f.tool("llvm-pdbutil", &["dump".as_ref(), "--summary".as_ref(), pdb.as_os_str()]);
        }
    }
}
