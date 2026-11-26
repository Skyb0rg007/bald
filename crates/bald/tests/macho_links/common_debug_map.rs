use crate::support::macho_tools;
use bald_test_support_macho::lld_pairs::{Image, LldPairs, N_FUN, N_GSYM, N_OSO};
use bald_test_support_macho::macho::Md;
use std::collections::BTreeSet;
use std::path::PathBuf;

const COMMON_USER: &str = "int common; int api(void) { return common; }";

#[test]
fn common_symbols_get_a_global_debug_map_entry() {
    if !macho_tools() {
        return;
    }
    let t = LldPairs::new();
    let obj = t.cc("arm64", COMMON_USER, &["-g", "-fcommon"], "c");
    for image in t.both("arm64", &[&obj], &["-dylib"]) {
        assert!(!image.stabs_of("_common", N_GSYM).is_empty(), "{:?}", image.stabs());
    }
}

#[test]
fn common_debug_entries_follow_the_winning_definition() {
    if !macho_tools() {
        return;
    }
    let t = LldPairs::new();
    for arch in ["arm64", "x86_64"] {
        for strong in [false, true] {
            let a = t.cc(arch, COMMON_USER, &["-g", "-fcommon"], "c");
            let definition = format!("int common{}", if strong { " = 7;" } else { ";" });
            let b = t.cc(arch, &definition, &["-g", "-fcommon"], "c");
            for flags in [&["-dylib"][..], &["-dylib", "-dead_strip"]] {
                for image in t.both(arch, &[&a, &b], flags) {
                    let records = image.stabs_of("_common", N_GSYM);
                    assert!(!records.is_empty(), "{arch} strong={strong}: {:?}", image.stabs());
                    let sections = image.sections();
                    for record in records {
                        assert_eq!(record.n_value, image.value("_common"), "{arch} strong={strong} {flags:?}");
                        assert!(record.n_sect > 0, "{arch} strong={strong} {flags:?}");
                        assert!(
                            sections.iter().any(|s| s.address <= record.n_value && record.n_value < s.address + s.size),
                            "{arch} strong={strong} {flags:?}"
                        );
                    }
                }
            }
        }
    }
}

/// `same.c` in two directories, each defining a common and a weak `api`.
fn same_basename_objects(md: &Md, arch: &str) -> Vec<PathBuf> {
    let target = format!("{arch}-apple-macos11");
    [
        ("first", "int common; __attribute__((weak)) int api(void){return common;}"),
        ("second", "int common; __attribute__((weak)) int api(void){return 7;}"),
    ]
    .into_iter()
    .map(|(directory, body)| {
        std::fs::create_dir_all(md.path(directory)).unwrap();
        md.compile(&["clang", "-target", &target], &format!("{directory}/same.c"), body, &["-g", "-fcommon"])
    })
    .collect()
}

#[test]
fn partial_debug_maps_keep_owners_that_share_a_basename() {
    if !macho_tools() {
        return;
    }
    let t = LldPairs::new();
    for arch in ["arm64", "x86_64"] {
        let inputs = same_basename_objects(&t.md, arch);
        let expected: BTreeSet<String> = inputs.iter().map(|p| p.to_string_lossy().into_owned()).collect();
        for order in [[&inputs[0], &inputs[1]], [&inputs[1], &inputs[0]]] {
            let order = order.map(PathBuf::as_path);
            let (moved, _) = t.link(arch, false, &order, &["-r"], true);
            let moved = moved.unwrap();
            let partial = Image::read(&moved);
            let (last, _) = t.link_ok(arch, false, &[&moved], &["-dylib"]);
            let strong = t.cc(arch, "int common = 9;", &["-g"], "c");
            let (overridden, _) = t.link_ok(arch, false, &[&moved, &strong], &["-dylib"]);
            let records = overridden.stabs_of("_common", N_GSYM);
            assert_eq!(records.len(), 1, "{:?}", overridden.stabs());
            assert_eq!(records[0].n_value, overridden.value("_common"));

            let owners: Vec<String> = last.stabs().into_iter().filter(|s| s.n_type == N_OSO).map(|s| s.name).collect();
            assert_eq!(owners.len(), 2, "{owners:?}");
            assert_eq!(owners.into_iter().collect::<BTreeSet<_>>(), expected);
            for (image, is_partial) in [(&partial, true), (&last, false)] {
                assert!(!image.stabs_of("_common", N_GSYM).is_empty());
                for stab in image.stabs() {
                    let what = (arch, order, is_partial, &stab.name);
                    if is_partial && (stab.name.as_str(), stab.n_type) == ("_common", N_GSYM) {
                        assert_eq!((stab.n_sect, stab.n_value), (0, 0), "{what:?}");
                    } else if [("_common", N_GSYM), ("_api", N_FUN)].contains(&(stab.name.as_str(), stab.n_type)) {
                        assert_eq!(stab.n_value, image.value(&stab.name), "{what:?}");
                        assert!(stab.n_sect > 0, "{what:?}");
                    }
                }
            }
        }
    }
}
