//! Debug relocations against a discarded COMDAT copy in `-r` output: LLD
//! neutralizes them to `R_*_NONE` keeping the addend, while GNU ld keeps
//! RISC-V and LoongArch relocations against the copy's locals.

use bald_test_support_base::elf_tools::readelf_stdout;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::have;
use bald_test_support_lld::{Flavor, reference_lld_path};

fn rows(t: &AsmLinks, object: &str) -> Vec<Vec<String>> {
    let text = readelf_stdout(&["-rW"], &t.path(object));
    text.lines().map(|row| row.split_whitespace().map(str::to_owned).collect()).collect()
}

fn zeros(field: &str) -> bool {
    field.bytes().all(|byte| byte == b'0')
}

/// A second partial must preserve the neutralized addend too.
#[test]
fn lld_partial_links_neutralize_discarded_section_relocations() {
    if !have(&["clang"]) {
        return;
    }
    let t = AsmLinks::new();
    let linkers = [reference_lld_path(Flavor::LdLld), t.bald("ld.lld")];
    let source = ".section .text.foo,\"axG\",@progbits,foo,comdat\n.globl foo\n\
                  foo: .long 0\n.section .debug_info,\"\",@progbits\n.quad .text.foo+3\n";
    for arch in ["x86_64", "aarch64", "riscv64", "loongarch64", "powerpc64le"] {
        let target = format!("{arch}-linux-gnu");
        let a = t.obj_for("a", &target, &[], source);
        let b = t.obj_for("b", &target, &[], source);
        for linker in &linkers {
            t.link_to_ok(linker, "partial.o", &["-r", &a, &b], false);
            t.link_to_ok(linker, "again.o", &["-r", "partial.o"], false);
            for object in ["partial.o", "again.o"] {
                let neutralized = rows(&t, object).iter().any(|row| {
                    row.len() == 4
                        && row[0] == "0000000000000008"
                        && zeros(&row[1])
                        && row[2].starts_with("R_")
                        && row[2].ends_with("_NONE")
                        && row[3] == "3"
                });
                assert!(neutralized, "{arch} {} {object}", linker.display());
            }
        }
    }
}

/// Clang 18's LoongArch assembler folds temporary locals into the section
/// symbol. Both encodings must retain the same target.
#[test]
fn gnu_partial_links_keep_discarded_comdat_local_debug_relocations() {
    if !have(&["clang"]) {
        return;
    }
    let t = AsmLinks::new();
    for (arch, prefix) in [("riscv64", "RISCV"), ("loongarch64", "LARCH")] {
        let source = format!(
            ".section .text.foo,\"axG\",@progbits,foo,comdat\n.globl foo\n\
             .Lbegin:\nfoo: .long 0\n.Llocal: .long 0\n\
             .section .debug_info,\"\",@progbits\n.quad .Llocal+5\n\
             .reloc .,R_{prefix}_ADD64,.Llocal\n.reloc .,R_{prefix}_SUB64,.Lbegin\n.quad 0\n"
        );
        let target = format!("{arch}-linux-gnu");
        let a = t.obj_for("a", &target, &[], &source);
        let b = t.obj_for("b", &target, &[], &source);
        let word = format!("R_{prefix}_64");
        let local = rows(&t, &a).iter().any(|row| row.iter().any(|field| field == ".Llocal"));
        let targets = |rows: &[Vec<String>]| {
            rows.iter()
                .filter(|row| {
                    row.len() == 7
                        && row[2] == word
                        && row[5] == "+"
                        && if local {
                            u64::from_str_radix(&row[3], 16) == Ok(4) && row[4] == ".Llocal" && row[6] == "5"
                        } else {
                            zeros(&row[3]) && row[4] == ".text.foo" && row[6] == "9"
                        }
                })
                .count()
        };
        assert_eq!(targets(&rows(&t, &a)), 1, "{arch}");
        t.link_to_ok(&t.bald("ld.bfd"), "partial.o", &["-r", &a, &b], false);
        let partial = rows(&t, "partial.o");
        let count = |kind: &str| partial.iter().filter(|row| row.get(2).map(String::as_str) == Some(kind)).count();
        assert_eq!(count(&format!("R_{prefix}_NONE")), 0, "{arch}: {partial:?}");
        for kind in ["64", "ADD64", "SUB64"] {
            assert_eq!(count(&format!("R_{prefix}_{kind}")), 2, "{arch} {kind}: {partial:?}");
        }
        assert_eq!(targets(&partial), 2, "{arch}: {partial:?}");
    }
}
