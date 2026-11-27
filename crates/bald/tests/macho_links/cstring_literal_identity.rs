//! C-string literals keep their bytes, interior and empty strings, aliases
//! and cross-section merging through dead stripping, folding, renames,
//! `-r` and retained relinks, as in ld64.lld.

use crate::dylib_link_fixture::{ARCHES, DylibLinks};
use bald_test_support_macho::lld_pairs::Image;
use bald_test_support_macho::macho::have_tools;
use std::path::Path;

/// The address `pointer` holds, after checking `expected` is there.
fn string_at(image: &Image, pointer: &str, expected: &[u8]) -> u64 {
    let address = image.u64(image.value(pointer));
    assert_eq!(image.bytes(address, expected.len()), expected, "{pointer}");
    address
}

/// Whether `_other`'s identical string in another section shares `_p`'s.
fn strings_merged(path: &Path) -> bool {
    let image = Image::read(path);
    let p = string_at(&image, "_p", b"prefix-suffix\0");
    assert_eq!(string_at(&image, "_q", b"suffix\0"), p + 7);
    string_at(&image, "_empty", b"\0");
    string_at(&image, "_other", b"prefix-suffix\0") == p
}

#[test]
fn interior_and_empty_strings_and_cross_section_merging_match_reference() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = DylibLinks::new();
    for arch in ARCHES {
        let objects = [
            t.cc(
                arch,
                ".section __TEXT,__cstring,cstring_literals\nLstr:.asciz \"prefix-suffix\"\n.asciz \"\"\n\
                 .data\n.globl _p,_q,_empty\n_p:.quad Lstr\n_q:.quad Lstr+7\n_empty:.quad Lstr+13\n\
                 .subsections_via_symbols\n",
            ),
            t.cc(
                arch,
                ".section __TEXT,__other,cstring_literals\nLstr:.asciz \"prefix-suffix\"\n\
                 .data\n.globl _other\n_other:.quad Lstr\n.subsections_via_symbols\n",
            ),
        ];
        let objects: Vec<&Path> = objects.iter().map(|p| p.as_path()).collect();
        let mut expected = false;
        for flags in [&[][..], &["-dead_strip"], &["--icf=all"]] {
            expected = strings_merged(&t.link(arch, &objects, flags, true, false));
            assert_eq!(strings_merged(&t.link(arch, &objects, flags, false, false)), expected, "{arch} {flags:?}");
        }
        for _ in 0..2 {
            assert_eq!(strings_merged(&t.link(arch, &objects, &[], false, true)), expected, "{arch}");
        }
        let extra = t.cc(arch, ".data\n.globl _new\n_new:.space 8192\n");
        let grown = [&[extra.as_path()][..], &objects].concat();
        assert_eq!(strings_merged(&t.link(arch, &grown, &[], false, true)), expected, "{arch}");
    }
}

#[test]
fn string_aliases_survive_renames_merges_and_edits() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = DylibLinks::new();
    let renames: [&[&str]; 3] = [
        &[],
        &["-rename_section", "__TEXT", "__other", "__TEXT", "__cstring"],
        &["-rename_section", "__TEXT", "__cstring", "__TEXT", "__literal"],
    ];
    for arch in ARCHES {
        for word in ["prefix-suffix", "prefix-other!", "prefix-suffix"] {
            let texts = [word, "prefix-suffix"];
            let inputs: Vec<_> = [(0, "__cstring"), (1, "__other")]
                .map(|(i, section)| {
                    t.cc_named(
                        arch,
                        &format!("string-{i}"),
                        &format!(
                            ".section __TEXT,{section},cstring_literals\n.globl _str{i},_alias{i}\n_str{i}:\n\
                             _alias{i}:.asciz \"{}\"\n.data\n.globl _ptr{i},_inner{i}\n_ptr{i}:.quad _alias{i}\n\
                             _inner{i}:.quad _str{i}+7\n.subsections_via_symbols\n",
                            texts[i]
                        ),
                    )
                })
                .into();
            let inputs: Vec<&Path> = inputs.iter().map(|p| p.as_path()).collect();
            for rename in renames {
                for partial in [false, true] {
                    let combined = partial.then(|| t.partial(arch, &inputs, "strings-partial.o"));
                    let objects = combined.as_deref().map_or(inputs.clone(), |p| vec![p]);
                    for (reference, cached) in [(true, false), (false, false), (false, true)] {
                        let flags = [&["-dead_strip"][..], rename].concat();
                        let image = Image::read(&t.link(arch, &objects, &flags, reference, cached));
                        let what = (arch, word, rename, partial, reference, cached);
                        for (i, text) in texts.iter().enumerate() {
                            let full = image.u64(image.value(&format!("_ptr{i}")));
                            let inner = image.u64(image.value(&format!("_inner{i}")));
                            assert_eq!(
                                image.bytes(full, text.len() + 1),
                                [text.as_bytes(), b"\0"].concat(),
                                "{what:?}"
                            );
                            assert_eq!(inner, full + 7, "{what:?}");
                            assert_eq!(
                                image.value(&format!("_str{i}")),
                                image.value(&format!("_alias{i}")),
                                "{what:?}"
                            );
                        }
                    }
                }
                if rename.is_empty() {
                    // A missing terminator must fail promptly even during
                    // retained graph reuse, rather than reuse old atoms.
                    let bad = t.cc(arch, ".section __TEXT,__cstring,cstring_literals\n.ascii \"bad\"\n");
                    t.link_expecting(arch, &[&inputs[..], &[&bad]].concat(), &[], false, true, false);
                }
            }
        }
    }
}
