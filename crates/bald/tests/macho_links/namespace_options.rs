use crate::support::{macho_tools, macos11_pairs};
use bald_test_support_macho::macho::objdump;

const MH_TWOLEVEL: u32 = 0x80;

#[test]
fn flat_namespace_still_rejects_undefined_symbols() {
    if !macho_tools() {
        return;
    }
    let t = macos11_pairs();
    for (arch, call) in [("arm64", "bl"), ("x86_64", "callq")] {
        let obj = t.asm(arch, &format!(".text\n.globl _main\n_main:{call} _missing\nret\n"));
        for reference in [false, true] {
            let (_, log) = t.link(arch, reference, &[&obj], &["-dylib", "-flat_namespace"], false);
            assert!(log.contains("_missing"), "{arch} reference={reference}: {log}");
            t.link_ok(arch, reference, &[&obj], &["-dylib", "-flat_namespace", "-undefined", "dynamic_lookup"]);
        }
    }
}

#[test]
fn the_last_namespace_option_wins() {
    if !macho_tools() {
        return;
    }
    let t = macos11_pairs();
    for arch in ["arm64", "x86_64"] {
        let obj = t.asm(arch, ".text\n.globl _main\n_main:ret\n");
        for reference in [false, true] {
            for (first, last, twolevel) in [("flat", "twolevel", true), ("twolevel", "flat", false)] {
                let flags = ["-dylib", &format!("-{first}_namespace"), &format!("-{last}_namespace")];
                let (image, _) = t.link_ok(arch, reference, &[&obj], &flags);
                assert_eq!(image.header_flags() & MH_TWOLEVEL != 0, twolevel, "{arch} {flags:?} reference={reference}");
            }
        }
    }
}

#[test]
fn suppress_and_warning_require_a_flat_namespace() {
    if !macho_tools() {
        return;
    }
    let t = macos11_pairs();
    for arch in ["arm64", "x86_64"] {
        let obj = t.asm(arch, ".text\n.globl _main\n_main:ret\n");
        for reference in [false, true] {
            for policy in ["suppress", "warning"] {
                let (_, log) = t.link(arch, reference, &[&obj], &["-dylib", "-undefined", policy], false);
                assert!(log.contains("only valid"), "{arch} {policy} reference={reference}: {log}");
                let later_twolevel = ["-dylib", "-undefined", policy, "-flat_namespace", "-twolevel_namespace"];
                t.link(arch, reference, &[&obj], &later_twolevel, false);
                for valid in [
                    &["-undefined", policy, "-flat_namespace"][..],
                    &["-flat_namespace", "-undefined", policy],
                    &["-undefined", policy, "-undefined", "error"],
                ] {
                    t.link_ok(arch, reference, &[&obj], &[&["-dylib"], valid].concat());
                }
            }
        }
    }
}

#[test]
fn flat_namespace_aliases_are_bound_by_alias_name() {
    if !macho_tools() {
        return;
    }
    let t = macos11_pairs();
    for (arch, call) in [("arm64", "bl"), ("x86_64", "callq")] {
        let source = format!(".text\n.globl _real,_main\n_real:ret\n_main:{call} _alias\nret\n.data\n.quad _alias\n");
        let obj = t.asm(arch, &source);
        for reference in [false, true] {
            for filtering in [&[][..], &["-exported_symbol", "_alias"]] {
                let aliases = ["-alias", "_middle", "_alias", "-alias", "_real", "_middle"];
                let flags = [&["-dylib", "-flat_namespace", "-undefined", "dynamic_lookup"][..], &aliases, filtering];
                let (out, _) = t.link(arch, reference, &[&obj], &flags.concat(), true);
                let binds = objdump(&["--macho", "--bind", "--lazy-bind"], &out.unwrap());
                assert!(
                    binds.lines().any(|l| l
                        .split_whitespace()
                        .collect::<Vec<_>>()
                        .windows(2)
                        .any(|w| w == ["flat-namespace", "_alias"])),
                    "{arch} {filtering:?} reference={reference}:\n{binds}"
                );
            }
        }
    }
}
