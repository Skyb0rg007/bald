//! Local definitions keep their object's identity: a local name never
//! binds to another object's global, private commons can be stripped, and
//! equally named local personalities keep separate GOT slots, as in
//! ld64.lld.

use crate::dylib_link_fixture::{ARCHES, DylibLinks, Image};
use bald_test_support_macho::macho::have_tools;

fn got(image: &Image) -> (u64, u64) {
    let (address, size, _) = image.sections[&("__DATA_CONST".to_owned(), "__got".to_owned())];
    (address, size)
}

#[test]
fn local_symbol_name_does_not_reach_another_objects_global() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = DylibLinks::new();
    for arch in ARCHES {
        let local = t.cc(arch, ".data\n.globl _entry\n_entry:.quad _same\n_same:.quad 123\n.subsections_via_symbols\n");
        let global = t.cc(arch, ".data\n.globl _same\n_same:.quad _missing\n.subsections_via_symbols\n");
        for reference in [true, false] {
            let flags = ["-dead_strip", "-exported_symbol", "_entry"];
            let image = Image::read(&t.link(arch, &[&local, &global], &flags, reference, false));
            assert_eq!(image.u64(image.u64(image.symbols["_entry"])), 123, "{arch} reference={reference}");
        }
    }
}

#[test]
fn private_common_can_be_dead_stripped_from_a_dylib() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = DylibLinks::new();
    for arch in ARCHES {
        let obj = t.cc(arch, ".text\n.globl _f\n_f:ret\n.private_extern _hidden\n.comm _hidden,4096,4\n");
        for reference in [true, false] {
            let image = Image::read(&t.link(arch, &[&obj], &["-dead_strip"], reference, false));
            assert!(!image.symbols.contains_key("_hidden"), "{arch} reference={reference}");
            assert!(!image.sections.contains_key(&("__DATA".to_owned(), "__common".to_owned())), "{arch} {reference}");
        }
        let image = Image::read(&t.link(arch, &[&obj], &["-dead_strip", "-u", "_hidden"], false, false));
        assert!(image.symbols.contains_key("_hidden"), "{arch}");
    }
}

#[test]
fn local_personalities_keep_their_object_identity() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = DylibLinks::new();
    let flags = ["-dead_strip", "-exported_symbol", "_f", "-exported_symbol", "_g"];
    for arch in ARCHES {
        let source = |name: &str, body: &str| {
            t.cc_named(
                arch,
                &format!("{arch}-personality{name}"),
                &format!(
                    ".text\n.globl {name}\n{name}:\n.cfi_startproc\n.cfi_personality 155, _personality\n{body}\
                     .cfi_endproc\n_personality:ret\n.subsections_via_symbols\n"
                ),
            )
        };
        let objects = [source("_f", "ret\n"), source("_g", "ret\n")];
        let inputs = [objects[0].as_path(), &objects[1]];
        for reference in [true, false] {
            let image = Image::read(&t.link(arch, &inputs, &flags, reference, false));
            let (got, size) = got(&image);
            assert_eq!(size, 16, "{arch} reference={reference}");
            let (first, second) = (image.u64(got), image.u64(got + 8));
            assert!(first > 0 && second > 0 && first != second, "{arch} reference={reference}: {first:#x} {second:#x}");
            // Each compact-unwind personality array entry names its own slot.
            let unwind = image.sections[&("__TEXT".to_owned(), "__unwind_info".to_owned())].0;
            let offset = u64::from(image.u32(unwind + 12));
            let count = u64::from(image.u32(unwind + 16));
            if arch == "arm64" || count != 0 {
                assert_eq!(count, 2, "{arch} reference={reference}");
                let entries: Vec<u64> = (0..count).map(|i| u64::from(image.u32(unwind + offset + i * 4))).collect();
                assert!(entries.contains(&got) && entries.contains(&(got + 8)), "{arch} {reference}: {entries:x?}");
            } else {
                // x86 CFI personalities may stay encoded in __eh_frame;
                // their GOT pointers above must still remain distinct.
                assert!(image.sections.contains_key(&("__TEXT".to_owned(), "__eh_frame".to_owned())), "{arch}");
            }
        }
        t.link(arch, &inputs, &flags, false, true);
        source("_f", "nop\nnop\nret\n");
        let image = Image::read(&t.link(arch, &inputs, &flags, false, true));
        let (got, _) = got(&image);
        let slots = [image.u64(got), image.u64(got + 8)];
        assert_ne!(slots[0], slots[1], "{arch}");
        let ret: &[u8] = if arch == "arm64" { &[0xc0, 0x03, 0x5f, 0xd6] } else { &[0xc3] };
        for address in slots {
            assert_eq!(image.bytes(address, ret.len()), ret, "{arch} {address:#x}");
        }
    }
}
