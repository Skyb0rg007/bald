#![cfg(target_os = "linux")]
//! `MEMORY` attribute matching, default region choice and overflow policy,
//! compared with GNU ld 2.44.

use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_host_tools::gnu_ld;
use std::path::PathBuf;

const DISCARD_REST: &str = "/DISCARD/ : { *(*) } }";

/// `.probe`'s type, flags, address and size, and `probe_start`'s value, size
/// and owning section.
type Placement = (Option<(u32, u64, u64, u64)>, (u64, u64, String));

fn setup() -> Option<(AsmLinks, [PathBuf; 2])> {
    if !elf_x86_64_host() || !gnu_ld().is_file() {
        eprintln!("skipping: needs GNU ld 2.44 on an x86-64 Linux ELF host");
        return None;
    }
    let t = AsmLinks::new();
    let linkers = [gnu_ld(), t.bald("ld.bfd")];
    Some((t, linkers))
}

fn assemble(t: &AsmLinks, name: &str, source: &str) {
    t.write(&format!("{name}.s"), source);
    t.tool("as", &[&format!("{name}.s"), "-o", &format!("{name}.o")]);
}

fn probe(t: &AsmLinks, flags: &str, kind: &str, size: u32) {
    assemble(
        t,
        "input",
        &format!(".section .probe,\"{flags}\",@{kind}\n.globl probe_start\nprobe_start:\n.space {size}\n"),
    );
}

fn placement(t: &AsmLinks) -> Placement {
    let image = Image::read(&t.path("out"));
    let section = image.sections.iter().rfind(|s| s.name == ".probe").map(|s| (s.kind, s.flags, s.addr, s.size));
    let symbol = image.symbol_records(false)["probe_start"];
    let owner = match symbol.shndx {
        0 => "UND".to_owned(),
        0xfff1 => "ABS".to_owned(),
        index => image.sections[usize::from(index)].name.clone(),
    };
    (section, (symbol.value, symbol.size, owner))
}

/// Link `input.o` with `script` by GNU ld and then bald, requiring the same
/// placement; bald's output stays in `out`.
fn agree(t: &AsmLinks, linkers: &[PathBuf], script: &str) -> Placement {
    t.write("script.ld", script);
    let placements: Vec<Placement> = linkers
        .iter()
        .map(|linker| {
            t.link_ok(linker, &["-T", "script.ld", "input.o"]);
            placement(t)
        })
        .collect();
    assert_eq!(placements[1], placements[0], "{script}");
    placements.into_iter().next().unwrap()
}

fn overflows(t: &AsmLinks, linkers: &[PathBuf], script: &str) {
    t.write("script.ld", script);
    for linker in linkers {
        let output = t.link(linker, &["-T", "script.ld", "input.o"]);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{} accepted {script}", linker.display());
        let lower = stderr.to_lowercase();
        assert!(lower.contains("overflow") || lower.contains("will not fit"), "{}: {stderr}", linker.display());
        assert!(stderr.contains("first"), "{}: {stderr}", linker.display());
    }
}

/// Writable code, NOTE and TLS must use their real input properties. A lone
/// lowercase `l` is GNU's LENGTH keyword, so `L` and `il` stand for it.
#[test]
fn section_capabilities_match_each_attribute_spelling() {
    let Some((t, linkers)) = setup() else { return };
    let classes = [
        ("ax", "progbits"),
        ("awx", "progbits"),
        ("a", "progbits"),
        ("aw", "progbits"),
        ("a", "note"),
        ("awT", "progbits"),
        ("awT", "nobits"),
        ("aw", "nobits"),
        ("a", "nobits"),
        ("", "progbits"),
    ];
    let attributes = [
        "r", "w", "x", "a", "i", "il", "rx", "xr", "rw", "wr", "rwx", "wxr", "a!x", "a!x!x", "r!w!x", "r!wx", "w!x",
        "x!w", "ai!rx", "ia!xr", "R", "W", "X", "A", "I", "L", "!x", "!x!x", "!r", "!w", "!i", "!a",
    ];
    for (flags, kind) in classes {
        for size in [0, 16] {
            probe(&t, flags, kind, size);
            for attribute in attributes {
                agree(
                    &t,
                    &linkers,
                    &format!(
                        "MEMORY {{ first ({attribute}) : ORIGIN = 0x400000, LENGTH = 4096 \
                         second (rwxail) : ORIGIN = 0x500000, LENGTH = 4096 }} \
                         SECTIONS {{ .probe : {{ *(.probe) }} {DISCARD_REST}"
                    ),
                );
            }
        }
    }
}

#[test]
fn sections_take_the_first_eligible_region_unless_one_is_named() {
    let Some((t, linkers)) = setup() else { return };
    for (flags, kind) in
        [("ax", "progbits"), ("a", "progbits"), ("aw", "progbits"), ("aw", "nobits"), ("awT", "progbits")]
    {
        probe(&t, flags, kind, 16);
        for (region, expected) in [("", 0x400000), (">second", 0x500000), (">third", 0x600000)] {
            let script = format!(
                "MEMORY {{ first (rwxail) : ORIGIN = 0x400000, LENGTH = 4096 \
                 second (rwxail) : ORIGIN = 0x500000, LENGTH = 4096 \
                 third (!a) : ORIGIN = 0x600000, LENGTH = 4096 }} \
                 SECTIONS {{ .probe : {{ *(.probe) }} {region} {DISCARD_REST}"
            );
            let (section, _) = agree(&t, &linkers, &script);
            assert_eq!(section.map(|s| s.2), Some(expected), "{flags} {kind} {region}");
        }
    }
}

#[test]
fn an_overflowing_region_does_not_fall_through_to_a_later_eligible_one() {
    let Some((t, linkers)) = setup() else { return };
    probe(&t, "aw", "progbits", 16);
    for attributes in ["w", "a", "rwxail"] {
        let memory = format!(
            "MEMORY {{ first ({attributes}) : ORIGIN = 0x400000, LENGTH = 8 \
             second (w) : ORIGIN = 0x500000, LENGTH = 4096 }} "
        );
        overflows(&t, &linkers, &format!("{memory}SECTIONS {{ .probe : {{ *(.probe) }} {DISCARD_REST}"));
        let (section, _) =
            agree(&t, &linkers, &format!("{memory}SECTIONS {{ .probe : {{ *(.probe) }} >second {DISCARD_REST}"));
        assert_eq!(section.map(|s| s.2), Some(0x500000), "{attributes}");
    }
}

/// GNU ld must see a definition in bald's output, not an undefined symbol.
#[test]
fn an_empty_section_definition_stays_usable_by_a_later_link() {
    let Some((t, linkers)) = setup() else { return };
    probe(&t, "ax", "progbits", 0);
    agree(
        &t,
        &linkers,
        &format!(
            "MEMORY {{ first (r) : ORIGIN = 0x400000, LENGTH = 4096 }} SECTIONS {{ .probe : {{ *(.probe) }} {DISCARD_REST}"
        ),
    );
    assemble(
        &t,
        "consumer",
        ".text\n.globl _start\n_start: mov $probe_start,%edi\nshr $22,%edi\nmov $60,%eax\nsyscall\n",
    );
    t.link_to_ok(&gnu_ld(), "consumer", &["--just-symbols=out", "consumer.o"], false);
    assert_eq!(t.exit_code("consumer"), Some(1));
}

#[test]
fn an_empty_section_definition_keeps_a_live_neighbour() {
    let Some((t, linkers)) = setup() else { return };
    assemble(&t, "input", ".text\n.byte 0xc3\n.section .probe,\"a\",@progbits\n.globl probe_start\nprobe_start:\n");
    agree(
        &t,
        &linkers,
        &format!(
            "MEMORY {{ first (r) : ORIGIN = 0x400000, LENGTH = 4096 }} \
             SECTIONS {{ .text : {{ *(.text) }} .probe : {{ *(.probe) }} {DISCARD_REST}"
        ),
    );
}
