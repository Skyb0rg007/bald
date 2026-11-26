#![cfg(target_os = "linux")]
//! The library ordinal of a chained-fixups import from a dylib or bundle,
//! under two-level and flat lookup, against ld64.lld.

use bald_test_support_macho::image::chained_imports;
use bald_test_support_macho::lld_pairs::LldPairs;
use bald_test_support_macho::macho::have_tools;

/// Weak definitions coalesce even under flat lookup (-3); ordinary flat
/// imports use the flat-lookup ordinal (-2).
#[test]
fn chained_imports_coalesce_weak_providers_under_flat_lookup() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = LldPairs::new();
    for arch in ["arm64", "x86_64"] {
        let object = t.cc(arch, "long weakfn(long); long use(long x){return weakfn(x);}", &["-O1"], "c");
        for weak_provider in [false, true] {
            let kind = if weak_provider { "weak-symbols" } else { "symbols" };
            let stub =
                t.stub(&format!("exports:\n  - targets: [ arm64-macos, x86_64-macos ]\n    {kind}: [ _weakfn ]\n"));
            for output in ["-dylib", "-bundle"] {
                for flat in [false, true] {
                    let ordinal = if weak_provider {
                        -3
                    } else if flat {
                        -2
                    } else {
                        1
                    };
                    let mut flags = vec![output, "-undefined", "dynamic_lookup"];
                    if flat {
                        flags.push("-flat_namespace");
                    }
                    for image in t.both(arch, &[&object, &stub], &flags) {
                        let imports: Vec<(i8, bool)> = chained_imports(&image.data)
                            .into_iter()
                            .filter(|(name, _)| name == "_weakfn")
                            .map(|(_, record)| (record as u8 as i8, record & 0x100 != 0))
                            .collect();
                        assert_eq!(imports, [(ordinal, false)], "{arch} weak={weak_provider} {flags:?}");
                    }
                }
            }
        }
    }
}
