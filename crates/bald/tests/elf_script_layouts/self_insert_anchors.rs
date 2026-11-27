//! `INSERT` anchored at a section the inserted script itself describes, and
//! orphan order, compared with GNU ld 2.44 and LLD.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::gnu_ld;
use bald_test_support_lld::Flavor;
use std::path::Path;

/// The section headers of `out` among `names`, in order.
fn sections_among(t: &AsmLinks, names: &[&str]) -> Vec<String> {
    t.readelf("-SW")
        .lines()
        .filter_map(|line| line.split_once(']')?.1.split_whitespace().next())
        .filter(|name| names.contains(name))
        .map(str::to_owned)
        .collect()
}

/// The link fails, naming `name`, without a panic: its exit status.
fn refused(t: &AsmLinks, linker: &Path, args: &[&str], name: &str) -> Option<i32> {
    let output = t.link(linker, args);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{} {args:?} linked", linker.display());
    assert!(stderr.contains(name) && !stderr.contains("panicked"), "{}: {stderr}", linker.display());
    output.status.code()
}

#[test]
fn orphans_keep_their_first_input_order() {
    let Some(t) = AsmLinks::ready(&["clang", "readelf"], true) else { return };
    let obj = t.obj(
        "orphans",
        ".section zzz,\"a\",@progbits\n.globl zsym\nzsym: .byte 1\n.section aaa,\"a\",@progbits\n.globl asym\nasym: .byte 2\n.section .note.GNU-stack,\"\",@progbits\n",
    );
    for linker in t.pairs().iter().flatten() {
        t.link_ok(linker, &["entry.o", &obj]);
        let symbols = t.symbols();
        assert!(symbols["zsym"] < symbols["asym"], "{}", linker.display());
    }
}

#[test]
fn inserting_relative_to_a_section_of_the_same_script_is_an_error() {
    let Some(t) = AsmLinks::ready(&["clang"], true) else { return };
    let obj = t.obj(
        "orphans",
        ".section aaa,\"a\",@progbits\n.byte 1\n.section zzz,\"a\",@progbits\n.byte 2\n.section .note.GNU-stack,\"\",@progbits\n",
    );
    for direction in ["AFTER", "BEFORE"] {
        t.write("script", &format!("SECTIONS {{ .aaa : {{ *(aaa) }} .zzz : {{ *(zzz) }} }} INSERT {direction} .zzz;"));
        for linker in t.pairs().iter().flatten() {
            assert_eq!(
                refused(&t, linker, &["entry.o", &obj, "-T", "script"], ".zzz"),
                Some(1),
                "{}",
                linker.display()
            );
        }
    }
}

/// A same-named orphan input does not provide another output description.
#[test]
fn prefixed_names_are_not_default_self_insert_anchors() {
    let Some(t) = AsmLinks::ready(&["clang"], true) else { return };
    for name in [".text.extra", ".note.custom", ".rela.custom", ".gnu.version_custom", ".debug_extra", ".toc", ".sdata"]
    {
        let obj = t.obj("anchor", &format!(".section {name},\"a\",@progbits\n.byte 1\n"));
        for direction in ["BEFORE", "AFTER"] {
            t.write("script", &format!("SECTIONS {{ {name} : {{ *({name}) }} }} INSERT {direction} {name};"));
            for linker in t.pairs().iter().flatten() {
                refused(&t, linker, &["entry.o", &obj, "-T", "script"], name);
            }
        }
    }
}

#[test]
fn an_empty_self_insert_is_an_error() {
    let Some(t) = AsmLinks::ready(&["clang"], true) else { return };
    for direction in ["BEFORE", "AFTER"] {
        t.write("script", &format!("SECTIONS {{ .missing : {{ }} }} INSERT {direction} .missing;"));
        for linker in t.pairs().iter().flatten() {
            refused(&t, linker, &["entry.o", "-T", "script"], ".missing");
        }
    }
}

/// GNU retains virtual default anchors; LLD requires an external anchor.
#[test]
fn gnu_keeps_default_sections_as_self_insert_anchors() {
    let Some(t) = AsmLinks::ready(&["clang", "readelf"], true) else { return };
    for name in [".text", ".data", ".rodata", ".comment", ".debug_info", ".init_array"] {
        for direction in ["BEFORE", "AFTER"] {
            t.write(
                "script",
                &format!(
                    "SECTIONS {{ .first : {{ BYTE(1) }} {name} : {{ *({name}) BYTE(2) }} .last : {{ BYTE(3) }} }} INSERT {direction} {name};"
                ),
            );
            t.agree(&[gnu_ld(), t.bald("bald")], &["entry.o", "-T", "script"], |t| {
                sections_among(t, &[".first", name, ".last"])
            });
            for linker in t.lld_pair(Flavor::LdLld) {
                refused(&t, &linker, &["entry.o", "-T", "script"], name);
            }
        }
    }
}

#[test]
fn an_anchor_from_another_insert_group_places_the_insertion() {
    let Some(t) = AsmLinks::ready(&["clang", "readelf"], true) else { return };
    for direction in ["BEFORE", "AFTER"] {
        t.write(
            "script",
            &format!(
                "SECTIONS {{ .anchor : {{ BYTE(1) }} }} INSERT AFTER .text; SECTIONS {{ .moved : {{ BYTE(2) }} }} INSERT {direction} .anchor;"
            ),
        );
        let linkers: Vec<_> = t.pairs().into_iter().flatten().collect();
        t.agree(&linkers, &["entry.o", "-T", "script"], |t| sections_among(t, &[".text", ".anchor", ".moved"]));
    }
}
