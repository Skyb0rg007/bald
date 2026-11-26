use crate::support::{macho_tools, macos11_pairs};

const MAIN: &str = ".text\n.globl _main\n_main:ret\n";

/// LLD keeps every dylib common even under export filters; bald can still
/// strip the unpinned one, as its policy allows.
#[test]
fn no_dead_strip_keeps_common_definitions() {
    if !macho_tools() {
        return;
    }
    let t = macos11_pairs();
    let flags = ["-dylib", "-dead_strip", "-unexported_symbol", "*"];
    for arch in ["arm64", "x86_64"] {
        let main = t.asm(arch, MAIN);
        let common = t.asm(arch, ".comm _kept,32,4\n.no_dead_strip _kept\n.comm _discarded,32,4\n");
        for reference in [false, true] {
            let (image, _) = t.link_ok(arch, reference, &[&main, &common], &flags);
            assert!(image.has("_kept"), "{arch} reference={reference}");
            if !reference {
                assert!(!image.has("_discarded"), "{arch}");
                let (partial, _) = t.link(arch, false, &[&common], &["-r"], true);
                let (image, _) = t.link_ok(arch, false, &[&main, &partial.unwrap()], &flags);
                assert!(image.has("_kept"), "{arch} -r");
                assert!(!image.has("_discarded"), "{arch} -r");
            }
        }
    }
}

#[test]
fn initializer_and_terminator_section_types_are_roots_under_any_name() {
    if !macho_tools() {
        return;
    }
    let t = macos11_pairs();
    for arch in ["arm64", "x86_64"] {
        let main = t.asm(arch, MAIN);
        for kind in ["init", "term"] {
            let obj = t.asm(
                arch,
                &format!(
                    ".section __DATA,__custom_{kind},mod_{kind}_funcs\n.quad _callback\n.text\n_callback:ret\n\
                     .subsections_via_symbols\n"
                ),
            );
            for reference in [false, true] {
                let (image, _) = t.link_ok(arch, reference, &[&main, &obj], &["-dylib", "-dead_strip"]);
                let name = format!("__custom_{kind}");
                assert!(image.sections().iter().any(|s| s.name == name), "{arch} {kind} reference={reference}");
                assert!(image.has("_callback"), "{arch} {kind} reference={reference}");
            }
        }
    }
}
