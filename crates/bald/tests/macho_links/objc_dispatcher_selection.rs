#![cfg(target_os = "linux")]
//! `_objc_msgSend$<selector>` stubs bind the winning `_objc_msgSend`
//! (strong, weak, archived, aliased or imported) and yield to explicit
//! selector definitions, in retained and fresh links as in ld64.lld.

use crate::dylib_link_fixture::{ARCHES, DylibLinks, Image, binding_program, branch, returning};
use bald_test_support_macho::macho::have_tools;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

type Signature = (BTreeSet<Vec<u8>>, u64, Vec<&'static str>, Vec<(&'static str, Vec<String>)>, Option<Vec<u8>>);

/// The selector names and stub size, the first GOT slot's kind, the
/// dispatcher's bindings and its body. Incremental images reserve trailing
/// GOT capacity; the dispatcher is the only named slot in these fixtures.
fn signature(path: &Path) -> Signature {
    let image = Image::read(path);
    let section = |name: &str| image.sections.get(&("__TEXT".to_owned(), name.to_owned()));
    let names = section("__objc_methname")
        .map_or(&[][..], |&(_, size, offset)| &image.data[offset as usize..(offset + size) as usize]);
    let end = names.iter().rposition(|&b| b != 0).map_or(0, |at| at + 1);
    let names = names[..end].split(|&b| b == 0).map(<[u8]>::to_vec).collect();
    let stubs = section("__objc_stubs").map_or(0, |&(_, size, _)| size);
    let dispatcher = image.defined_address("_objc_msgSend");
    let raw = image.symbols.get("_objc_msgSend").copied().unwrap_or(0);
    let bindings = binding_program(path, "_objc_msgSend");
    let bound = bindings.iter().any(|(_, row)| row.len() > 1 && row[0] == "__got" && row[1] == "0");
    let mut slots = Vec::new();
    for ((_, name), &(_, size, offset)) in &image.sections {
        if name != "__got" {
            continue;
        }
        for at in (0..size).step_by(8) {
            let value = u64::from_le_bytes(image.data[(offset + at) as usize..][..8].try_into().unwrap());
            assert!(
                value == 0 || Some(value) == dispatcher || value == raw,
                "{}: {value:#x} {dispatcher:?}",
                path.display()
            );
            slots.push(if at == 0 && bound {
                "bound"
            } else if value == 0 {
                "zero"
            } else {
                "dispatcher"
            });
        }
    }
    assert!(!slots.is_empty(), "{}", path.display());
    slots.truncate(1);
    (names, stubs, slots, bindings, image.body("_objc_msgSend"))
}

/// ld64.lld's image. LLD 23 can discard the local dispatcher and publish its
/// dead-section tombstone in the symbol and GOT: then, keeping the export
/// policy, compare with the same reference input with GC disabled instead of
/// copying that bug.
fn reference(t: &DylibLinks, arch: &str, inputs: &[&Path], flags: &[&str], native: bool) -> PathBuf {
    let path = t.reference(arch, inputs, flags);
    let image = Image::read(&path);
    if !native || image.defined_address("_objc_msgSend").is_some() {
        return path;
    }
    assert!(flags.contains(&"-dead_strip"), "{flags:?}");
    assert_eq!(image.symbols.get("_objc_msgSend"), Some(&0xf000_0000_0000_0000));
    let kept: Vec<&str> = flags.iter().copied().filter(|flag| *flag != "-dead_strip").collect();
    let path = t.reference(arch, inputs, &kept);
    assert!(Image::read(&path).defined_address("_objc_msgSend").is_some());
    path
}

#[test]
fn selector_stubs_follow_dispatcher_winners_and_explicit_selector_definitions() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = DylibLinks::new();
    for arch in ARCHES {
        let call = branch(arch);
        let caller = t.cc(
            arch,
            &format!(".text\n.globl _func\n_func:\n{call} \"_objc_msgSend$first\"\n{call} \"_objc_msgSend$second\"\nret\n.subsections_via_symbols\n"),
        );
        let explicit = t
            .cc(arch, ".text\n.globl \"_objc_msgSend$first\"\n\"_objc_msgSend$first\":ret\n.subsections_via_symbols\n");
        let dispatcher = |weak: bool, name: &str, value| {
            let weak = if weak { format!(".weak_definition {name}\n") } else { String::new() };
            t.cc(
                arch,
                &format!(".text\n.globl {name}\n{weak}{name}:{}\n.subsections_via_symbols\n", returning(arch, value)),
            )
        };
        let strong = dispatcher(false, "_objc_msgSend", 11);
        let weak = dispatcher(true, "_objc_msgSend", 22);
        let alias = dispatcher(false, "_implementation", 33);
        let dylib = t.stub(
            arch,
            "dispatcher",
            &format!("exports:\n  - targets: [ {arch}-macos ]\n    symbols: [ _objc_msgSend ]\n"),
        );
        let archive = t.archive("dispatcher.a", &[&strong]);
        let aliasing = ["-alias", "_implementation", "_objc_msgSend"];
        let providers: [(Vec<&PathBuf>, &[&str]); 7] = [
            (vec![&strong], &[]),
            (vec![&weak], &[]),
            (vec![&archive], &[]),
            (vec![&weak, &strong], &[]),
            (vec![&alias], &aliasing),
            (vec![&dylib], &[]),
            (vec![&strong], &[]),
        ];
        for (provider, aliases) in &providers {
            for over in [&[][..], &[&explicit]] {
                for gc in [&[][..], &["-dead_strip", "-exported_symbol", "_func"]] {
                    let inputs: Vec<&Path> =
                        [&[&caller], &provider[..], over].concat().into_iter().map(PathBuf::as_path).collect();
                    let flags = [*aliases, gc].concat();
                    // LLD 23 crashes serializing an archive-provided dispatcher
                    // here: its oracle is the identical direct member.
                    let direct = if provider[..] == [&archive] { vec![&strong] } else { provider.clone() };
                    let reference_inputs: Vec<&Path> =
                        [&[&caller], &direct[..], over].concat().into_iter().map(PathBuf::as_path).collect();
                    let expected = reference(&t, arch, &reference_inputs, &flags, provider[..] != [&dylib]);
                    let warm = t.warm(arch, &inputs, &flags);
                    let fresh = t.fresh(arch, &inputs, &flags);
                    let what = (arch, &inputs, &flags);
                    assert_eq!(signature(&warm), signature(&expected), "{what:?}");
                    assert_eq!(signature(&warm), signature(&fresh), "{what:?}");
                    if !aliases.is_empty() {
                        for linked in [&warm, &expected, &fresh] {
                            let symbols = Image::read(linked).symbols;
                            assert_eq!(symbols["_objc_msgSend"], symbols["_implementation"], "{what:?}");
                        }
                    }
                    if !over.is_empty() {
                        let image = Image::read(&warm);
                        let at = image.symbols["_objc_msgSend$first"];
                        let ret: &[u8] = if arch == "arm64" { &[0xc0, 0x03, 0x5f, 0xd6] } else { &[0xc3] };
                        assert_eq!(image.bytes(at, ret.len()), ret, "{what:?}");
                    }
                }
            }
        }
    }

    for arch in ARCHES {
        let caller = t.cc(
            arch,
            &format!(
                ".text\n.globl _func\n_func:{} \"_objc_msgSend$edited\"\nret\n.subsections_via_symbols\n",
                branch(arch)
            ),
        );
        let provider = t.path("edited-dispatcher.o");
        let flags = ["-dead_strip", "-exported_symbol", "_func"];
        for weak in [false, true, false] {
            let definition = if weak { ".weak_definition _objc_msgSend\n" } else { "" };
            let current = t.cc(
                arch,
                &format!(
                    ".text\n.globl _objc_msgSend\n{definition}_objc_msgSend:{}\n.subsections_via_symbols\n",
                    returning(arch, if weak { 22 } else { 11 })
                ),
            );
            std::fs::copy(&current, &provider).unwrap();
            let inputs = [caller.as_path(), provider.as_path()];
            let expected = reference(&t, arch, &inputs, &flags, true);
            let warm = t.warm(arch, &inputs, &flags);
            let fresh = t.fresh(arch, &inputs, &flags);
            assert_eq!(signature(&warm), signature(&expected), "{arch} weak {weak}");
            assert_eq!(signature(&warm), signature(&fresh), "{arch} weak {weak}");
        }
    }
}

#[test]
fn selector_stubs_can_call_a_dispatcher_in_the_same_object() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = DylibLinks::new();
    for arch in ARCHES {
        let obj = t.cc(
            arch,
            &format!(
                ".text\n.globl _objc_msgSend, _func\n_objc_msgSend:ret\n_func:{} \"_objc_msgSend$test\"\nret\n\
                 .subsections_via_symbols\n",
                branch(arch)
            ),
        );
        for flags in [&[][..], &["-dead_strip", "-exported_symbol", "_func"]] {
            for reference in [true, false] {
                let image = Image::read(&t.link(arch, &[&obj], flags, reference, false));
                let what = (arch, flags, reference);
                let got = image.sections[&("__DATA_CONST".to_owned(), "__got".to_owned())].0;
                assert_eq!(image.u64(got), image.symbols["_objc_msgSend"], "{what:?}");
                assert!(image.symbols["_objc_msgSend"] > 0, "{what:?}");
                assert!(image.sections.contains_key(&("__TEXT".to_owned(), "__objc_stubs".to_owned())), "{what:?}");
            }
        }
    }
}
