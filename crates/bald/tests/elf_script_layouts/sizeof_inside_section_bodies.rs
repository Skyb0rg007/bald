//! `SIZEOF` of the output section being described, queried from inside and
//! after its body, compared with GNU ld 2.44 and LLD.

use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_host_tools::gnu_ld;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::{Path, PathBuf};

const START: &str = ".text\n.global _start\n_start: mov $60,%eax; mov $23,%edi; syscall\n";

fn setup() -> Option<AsmLinks> {
    if !elf_x86_64_host() {
        eprintln!("skipping: needs an x86-64 Linux ELF host");
        return None;
    }
    if !gnu_ld().is_file() {
        eprintln!("skipping: GNU ld 2.44 is not available");
        return None;
    }
    let t = AsmLinks::new();
    t.obj("start", START);
    Some(t)
}

/// The reference linker or bald, under the GNU or LLD personality.
fn linker(t: &AsmLinks, lld: bool, reference: bool) -> PathBuf {
    match (reference, lld) {
        (true, true) => reference_lld_path(Flavor::LdLld),
        (true, false) => gnu_ld(),
        (false, true) => t.bald("ld.lld"),
        (false, false) => t.bald("ld.bfd"),
    }
}

fn link(t: &AsmLinks, linker: &Path, script: &str, flags: &[&str], objects: &[&str]) {
    t.write("script.ld", script);
    t.link_ok(linker, &[&["-T", "script.ld"], flags, objects].concat());
}

fn values(t: &AsmLinks, names: &[&str]) -> Vec<u64> {
    names.iter().map(|name| t.symbol_value(name)).collect()
}

/// Section-relative values are compared, so INSERT's ordinary image base
/// does not affect this contract.
#[test]
fn sizeof_of_the_current_body_tracks_its_prefix() {
    let Some(t) = setup() else { return };
    t.obj("payload", ".section .payload,\"a\"\n.byte 0xaa\n");
    let names = ["before", "after_input", "after_align", "after_long", "outside", "previous"];
    for partial in [false, true] {
        for insert in [false, true] {
            let (prefix, address, advance) = if insert {
                ("", "", ". += 3;")
            } else {
                (".text 0x400000 : { *(.text) } ", "0x501003", ". = ALIGN(16);")
            };
            let script = format!(
                "SECTIONS {{ {prefix}.probe {address} : {{ before = SIZEOF(.probe); *(.payload) \
                 after_input = SIZEOF(.probe); {advance} after_align = SIZEOF(.probe); LONG(SIZEOF(.probe)); \
                 after_long = SIZEOF(.probe); previous = SIZEOF(.text); }} outside = SIZEOF(.probe); }}{}",
                if insert { " INSERT AFTER .text;" } else { "" }
            );
            let mut flags = Vec::new();
            if partial {
                flags.push("-r");
            }
            if insert {
                flags.push("-Ttext=0x400000");
            }
            for lld in [false, true] {
                let snapshots: Vec<_> = [true, false]
                    .into_iter()
                    .map(|reference| {
                        link(&t, &linker(&t, lld, reference), &script, &flags, &["start.o", "payload.o"]);
                        let image = Image::read(&t.path("out"));
                        let probe = image.sections.iter().find(|section| section.name == ".probe").unwrap();
                        let relative: Vec<i64> = names
                            .iter()
                            .map(|name| {
                                let symbol = t.symbol(name);
                                let value = u64::from_str_radix(&symbol[1], 16).unwrap() as i64;
                                value - if symbol[6] == "ABS" { 0 } else { probe.addr as i64 }
                            })
                            .collect();
                        (relative, probe.size, image.contents(probe).to_vec())
                    })
                    .collect();
                let why = format!("partial={partial} insert={insert} lld={lld}");
                assert_eq!(snapshots[1], snapshots[0], "{why}");
                if lld {
                    let (values, size, _) = &snapshots[1];
                    let size = *size as i64;
                    assert_eq!(values[..5], [0, 1, size - 4, size, size], "{why}");
                }
            }
        }
    }
}

#[test]
fn sizeof_controls_body_growth_and_cached_relinks() {
    let Some(t) = setup() else { return };
    let script = "SECTIONS { .text 0x400000 : { *(.text) } .probe 0x501003 : { before = SIZEOF(.probe); *(.payload) \
                  . += SIZEOF(.probe); doubled = SIZEOF(.probe); . = ALIGN(16); aligned = SIZEOF(.probe); } \
                  outside = SIZEOF(.probe); }";
    let names = ["before", "doubled", "aligned", "outside"];
    let bald = t.bald("ld.lld");
    for padding in [0, 3, 0] {
        t.obj("payload", &format!(".section .payload,\"a\"\n.byte 0xaa\n.space {padding}\n"));
        link(&t, &reference_lld_path(Flavor::LdLld), script, &[], &["start.o", "payload.o"]);
        let expected = values(&t, &names);
        assert_eq!(expected[..2], [0, 2 * (padding + 1)], "padding {padding}");
        t.write("script.ld", script);
        let args = ["-T", "script.ld", "--incremental", "start.o", "payload.o"];
        let fresh = t.link_to_ok(&bald, "out", &args, false);
        assert_eq!(values(&t, &names), expected, "padding {padding} fresh");
        for _ in 0..2 {
            assert!(t.link_to_ok(&bald, "out", &args, true) == fresh, "padding {padding}: cached relink differs");
            assert_eq!(values(&t, &names), expected, "padding {padding} cached");
        }
    }
}

type Case = (&'static [bool], &'static str, &'static [(&'static str, u64)]);

/// LLD leaves forward sizes deferred in -r links, so the forward query runs
/// only in final links. Empty backend sections can report an aligned VMA
/// beyond dot.
#[test]
fn sizeof_respects_description_identity_and_empty_backend_sections() {
    let Some(t) = setup() else { return };
    let cases: [Case; 3] = [
        (
            &[false, true],
            ".probe 0x501003 : { first = SIZEOF(.probe); BYTE(1); } \
             .probe : { other = SIZEOF(.probe); BYTE(2); last = SIZEOF(.probe); }",
            &[("first", 0), ("other", 1), ("last", 1)],
        ),
        (
            &[false],
            ".probe 0x501003 : { first = SIZEOF(.later); BYTE(1); last = SIZEOF(.later); } \
             .later : { BYTE(2); BYTE(3); BYTE(4); }",
            &[("first", 3), ("last", 3)],
        ),
        (
            &[false, true],
            ".got 0x501003 : { first = SIZEOF(.got); last = SIZEOF(.got); }",
            &[("first", 0), ("last", 0)],
        ),
    ];
    for (partials, body, expected) in cases {
        let script = format!("SECTIONS {{ .text 0x400000 : {{ *(.text) }} {body} }}");
        for &partial in partials {
            for reference in [true, false] {
                let flags: &[&str] = if partial { &["-r"] } else { &[] };
                link(&t, &linker(&t, true, reference), &script, flags, &["start.o"]);
                for (name, value) in expected {
                    let symbol = t.symbol(name);
                    let why = format!("{body} partial={partial} reference={reference} {name}");
                    assert_eq!(u64::from_str_radix(&symbol[1], 16).unwrap(), *value, "{why}");
                    assert_eq!(symbol[6], "ABS", "{why}");
                }
            }
        }
    }
}
