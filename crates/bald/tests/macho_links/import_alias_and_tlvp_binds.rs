use crate::support::{macho_tools, macos11_pairs};
use bald_test_support_macho::image::chained_imports;
use bald_test_support_macho::lld_pairs::Image;
use bald_test_support_macho::macho::objdump;
use std::path::Path;

/// Each chained import's name and signed library ordinal.
fn imports(image: &Path) -> Vec<(String, i8)> {
    chained_imports(&Image::read(image).data).into_iter().map(|(name, record)| (name, record as u8 as i8)).collect()
}

fn dump(image: &Path, option: &str) -> Vec<Vec<String>> {
    objdump(&["--macho", option], image)
        .lines()
        .map(|line| line.split_whitespace().map(str::to_owned).collect())
        .collect()
}

/// Imported aliases are a bald extension: the binding names the provider's
/// exported symbol.
#[test]
fn import_alias_pointers_bind_the_provider_name() {
    if !macho_tools() {
        return;
    }
    let t = macos11_pairs();
    for arch in ["arm64", "x86_64"] {
        let obj = t.asm(arch, ".data\n.globl _pointer\n_pointer:.quad _alias+16\n");
        let provider = t.asm(arch, ".data\n.globl _target\n_target:.quad 123\n");
        let flags = ["-dylib", "-install_name", "/provider.dylib"];
        let library = t.link(arch, false, &[&provider], &flags, true).0.unwrap();
        for chains in ["-fixup_chains", "-no_fixup_chains"] {
            let flags = ["-dylib", "-alias", "_target", "_middle", "-alias", "_middle", "_alias", chains];
            let image = t.link(arch, false, &[&obj, &library], &flags, true).0.unwrap();
            if chains == "-fixup_chains" {
                let imports = imports(&image);
                assert!(imports.contains(&("_target".into(), 1)), "{arch}: {imports:?}");
                assert!(!imports.contains(&("_alias".into(), 1)), "{arch}: {imports:?}");
            } else {
                let binds = dump(&image, "--bind");
                assert!(
                    binds.iter().any(|l| l.windows(3).any(|w| w == ["16", "provider", "_target"])),
                    "{arch}: {binds:?}"
                );
                assert!(!binds.iter().any(|l| l.windows(2).any(|w| w == ["provider", "_alias"])), "{arch}: {binds:?}");
            }
        }
    }
}

#[test]
fn weak_tlvp_slots_follow_coalescing() {
    if !macho_tools() {
        return;
    }
    let t = macos11_pairs();
    for (arch, access) in
        [("arm64", "adrp x0,_v@TLVPPAGE\nldr x0,[x0,_v@TLVPPAGEOFF]"), ("x86_64", "movq _v@TLVP(%rip),%rax")]
    {
        let obj = t.asm(
            arch,
            &format!(
                ".text\n.globl _main\n_main:{access}\nret\n\
                 .section __DATA,__thread_vars,thread_local_variables\n\
                 .globl _v\n.weak_definition _v\n_v:.quad __tlv_bootstrap\n.quad 0\n.quad _initial\n\
                 .section __DATA,__thread_data,thread_local_regular\n_initial:.quad 42\n"
            ),
        );
        for reference in [false, true] {
            for chains in ["-fixup_chains", "-no_fixup_chains"] {
                let flags = ["-dylib", "-undefined", "dynamic_lookup", chains];
                let image = t.link(arch, reference, &[&obj], &flags, true).0.unwrap();
                let what = format!("{arch} {chains} reference={reference}");
                if chains == "-fixup_chains" {
                    let imports = imports(&image);
                    assert!(imports.contains(&("_v".into(), -3)), "{what}: {imports:?}");
                } else {
                    let binds = dump(&image, "--weak-bind");
                    let slot = |l: &Vec<String>| l.iter().position(|w| w == "__thread_ptrs");
                    assert!(
                        binds.iter().any(|l| slot(l).is_some_and(|at| l[at + 1..].contains(&"_v".into()))),
                        "{what}"
                    );
                    assert!(dump(&image, "--rebase").iter().any(|l| slot(l).is_some()), "{what}");
                }
            }
        }
    }
}
