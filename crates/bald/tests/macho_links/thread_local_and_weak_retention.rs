use crate::support::macho_tools;
use bald_test_support_macho::lld_pairs::LldPairs;
use std::collections::BTreeSet;

const MH_HAS_TLV_DESCRIPTORS: u32 = 0x80_0000;

#[test]
fn dead_strip_drops_unreferenced_thread_locals() {
    if !macho_tools() {
        return;
    }
    let t = LldPairs::new();
    let obj = t.cc(
        "arm64",
        "static _Thread_local int unused = 7; _Thread_local int hidden __attribute__((visibility(\"hidden\"))) = 3; \
         int api(void) { return 1; }",
        &["-O0"],
        "c",
    );
    for image in t.both("arm64", &[&obj], &["-dylib", "-dead_strip"]) {
        assert!(!image.has("_hidden"));
        let names: Vec<String> = image.sections().into_iter().map(|s| s.name).collect();
        assert!(!names.iter().any(|name| name.starts_with("__thread")), "{names:?}");
    }
}

#[test]
fn dead_strip_keeps_exported_thread_locals_and_their_initializers() {
    if !macho_tools() {
        return;
    }
    let t = LldPairs::new();
    let obj = t.cc("arm64", "_Thread_local int kept = 7;", &[], "c");
    for image in t.both("arm64", &[&obj], &["-dylib", "-dead_strip", "-undefined", "dynamic_lookup"]) {
        assert!(image.has("_kept"));
        assert!(image.section("__DATA", "__thread_vars").is_some());
        assert!(image.section("__DATA", "__thread_data").is_some());
        assert_ne!(image.header_flags() & MH_HAS_TLV_DESCRIPTORS, 0);
    }
}

#[test]
fn dead_strip_retains_weak_definitions_like_lld() {
    if !macho_tools() {
        return;
    }
    let t = LldPairs::new();
    for arch in ["arm64", "x86_64"] {
        for pinned in [false, true] {
            let a = t.asm(
                arch,
                &format!(
                    ".text\n.globl _weak\n.weak_definition _weak\n_weak: ret\n.globl _unrelated\n_unrelated: ret\n\
                     .subsections_via_symbols\n{}",
                    if pinned { ".no_dead_strip _weak\n" } else { "" }
                ),
            );
            let b = t.asm(
                arch,
                ".text\n.globl _api\n_api: ret\n.globl _weak\n.weak_definition _weak\n_weak: nop; ret\n\
                 .subsections_via_symbols\n",
            );
            for objects in [[&a, &b], [&b, &a]] {
                for kind in ["-dylib", "-bundle"] {
                    let images =
                        t.both(arch, &objects.map(|p| p.as_path()), &[kind, "-dead_strip", "-exported_symbol", "_api"]);
                    let [candidate, reference] = images.map(|image| {
                        image
                            .symbols()
                            .into_keys()
                            .filter(|name| ["_weak", "_unrelated"].contains(&name.as_str()))
                            .collect::<BTreeSet<_>>()
                    });
                    let what = (arch, pinned, kind, objects);
                    assert_eq!(candidate, reference, "{what:?}");
                    assert!(!candidate.contains("_unrelated"), "{what:?}");
                }
            }
        }
    }
}

#[test]
fn relocatable_links_coalesce_weak_copies_only_in_subsections() {
    if !macho_tools() {
        return;
    }
    let t = LldPairs::new();
    let source =
        ".text\n.globl _weak, {name}\n.weak_definition _weak\n_weak: ret\n{name}: ret\n.subsections_via_symbols\n";
    for (split, size) in [(true, 12), (false, 16)] {
        let objects = ["_a", "_b"].map(|name| {
            let source = source.replace("{name}", name);
            t.asm("arm64", &if split { source } else { source.replace(".subsections_via_symbols", "") })
        });
        let (image, _) = t.link_ok("arm64", false, &objects.each_ref().map(|p| p.as_path()), &["-r"]);
        assert_eq!(image.section("", "__text").unwrap().size, size, "split={split}");
    }
}
