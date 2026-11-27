#![cfg(target_os = "linux")]
//! Script symbols defined by dot- and section-relative expressions keep the
//! reference's value and section across retained edits, and through a
//! partial link rebased by a final link and read by an absolute relocation,
//! against GNU ld 2.44 and LLD.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use std::path::Path;

const ENTRY: &str = ".text\n.globl _start\n_start: mov $60,%eax; mov $7,%edi; syscall\n";

/// `chosen`'s section name (`ABS` when absolute) and value in `path`.
fn chosen(path: &Path) -> (String, u64) {
    let image = Image::read(path);
    let record = image.symbol_record("chosen");
    (image.section_name(record.shndx).to_owned(), record.value)
}

fn script(position: &str, expression: &str) -> String {
    let assignment = format!("chosen = {expression}; ");
    let mut text = String::from("SECTIONS { . = 0x400000; ");
    if position == "before" {
        text += &assignment;
    }
    text += ".text : { start = .; *(.text) ";
    text += if position == "body" { &assignment } else { "" };
    text += "} ";
    if position == "data" {
        text += ". = ALIGN(0x1000); .data : { LONG(1); } ";
    }
    if position == "reset" {
        text += ". = 0x500000; ";
    }
    text += if matches!(position, "body" | "before") { "" } else { &assignment };
    text + "}\n"
}

#[test]
fn retained_expression_edits_keep_reference_sections_and_restore() {
    let Some(t) = AsmLinks::ready(&["clang"], true) else { return };
    let obj = t.obj("entry", ENTRY);
    t.write("layout.rsp", "-T layout.ld\n");
    let expressions = [
        ". + 1",
        "1 + .",
        ". - 2",
        ". | 16",
        ". & ~15",
        ". ^ 16",
        "start - .",
        "start + .",
        ". + .",
        "ABSOLUTE(.) + 1",
        "ABSOLUTE(. - 2)",
        ". - start",
        "start + 2",
        "ABSOLUTE(start) - 2",
        "ABSOLUTE(start) - 0",
        "ABSOLUTE(start) - start",
        "ABSOLUTE(start) + 2",
        "ABSOLUTE(ABSOLUTE(start) - 2)",
    ];
    let retained = ["@layout.rsp", obj.as_str()];
    for [reference, bald] in t.pairs() {
        for position in ["before", "text", "data", "reset", "body"] {
            for expression in expressions {
                let why = format!("{} {position} {expression}", bald.display());
                t.write("layout.ld", &script(position, expression));
                let args = ["-T", "layout.ld", &obj];
                let good = t.link_to(&reference, "reference", &args, false).status.success();
                let ordinary = t.link_to(&bald, "ordinary", &args, false);
                assert_eq!(ordinary.status.success(), good, "{why}: {}", String::from_utf8_lossy(&ordinary.stderr));
                if good {
                    assert_eq!(chosen(&t.path("ordinary")), chosen(&t.path("reference")), "{why}");
                }
                t.incremental_pair(&bald, &retained, good);
                let log = t.incremental_pair(&bald, &retained, good);
                if good {
                    // Incremental links reserve section space, so dot values
                    // can differ from an ordinary reference link.
                    assert_eq!(chosen(&t.path("out")).0, chosen(&t.path("reference")).0, "{why}");
                    assert_eq!(t.exit_code("out"), Some(7), "{why}");
                    assert!(log.contains("null-link:"), "{why}: {log}");
                }
            }
        }
        // An invalid edit keeps the previous image; returning to a known
        // valid expression reproduces fresh bytes.
        let valid = "SECTIONS { . = 0x400000; .text : { *(.text) } chosen = .; }\n";
        t.write("layout.ld", valid);
        t.incremental_pair(&bald, &retained, true);
        let before = std::fs::read(t.path("out")).unwrap();
        t.write("layout.ld", "SECTIONS { chosen = ; }\n");
        t.incremental_pair(&bald, &retained, false);
        t.write("layout.ld", valid);
        t.incremental_pair(&bald, &retained, true);
        assert_eq!(std::fs::read(t.path("out")).unwrap(), before, "{}", bald.display());
    }
}

#[test]
fn partial_links_rebase_expressions_for_absolute_relocation_consumers() {
    let Some(t) = AsmLinks::ready(&["clang"], true) else { return };
    let obj = t.obj("entry", &format!("{ENTRY}.data\n.globl pointer\npointer: .quad chosen\n"));
    t.write("final.ld", "SECTIONS { . = 0x600000; .text : { *(.text) } . = ALIGN(0x1000); .data : { *(.data) } }\n");
    for linkers in t.pairs() {
        for expression in [
            ". + 3",
            "3 + .",
            ". - 0",
            "start - .",
            "ABSOLUTE(.) + 3",
            "ABSOLUTE(start) - 2",
            "ABSOLUTE(start) - start",
            "ABSOLUTE(ABSOLUTE(start) - 2)",
        ] {
            t.write(
                "partial.ld",
                &format!(
                    "SECTIONS {{ .text : {{ start = .; *(.text) }} chosen = {expression}; .data : {{ *(.data) }} }}\n"
                ),
            );
            let (mut partials, mut finals) = (Vec::new(), Vec::new());
            for (linker, label) in linkers.iter().zip(["reference", "candidate"]) {
                let partial = format!("{label}.o");
                t.link_to_ok(linker, &partial, &["-r", "-T", "partial.ld", &obj], false);
                partials.push(chosen(&t.path(&partial)));
                t.link_to_ok(linker, label, &["-T", "final.ld", &partial], false);
                let decoded = chosen(&t.path(label));
                let image = Image::read(&t.path(label));
                let data = image.contents(image.expect(".data"));
                assert_eq!(u64::from_le_bytes(data[..8].try_into().unwrap()), decoded.1, "{expression} {label}");
                assert_eq!(t.exit_code(label), Some(7), "{expression} {label}");
                finals.push(decoded);
            }
            assert_eq!(partials[0], partials[1], "{expression} {}", linkers[1].display());
            assert_eq!(finals[0], finals[1], "{expression} {}", linkers[1].display());
        }
    }
}
