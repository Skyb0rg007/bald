#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
//! Decoders read only from the record that encloses them, framed as the
//! reference linkers frame it (D11), and coordinates keep their domain (D7).

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use std::process::Command;

fn notes(path: &std::path::Path) -> String {
    let output = Command::new("readelf")
        .arg("-nW")
        .arg(path)
        .output()
        .unwrap();
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// GNU ld (`elf_parse_notes`) and LLD (`Elf_Nhdr::getSize`) pad each note's
/// name and descriptor to an 8-aligned section's alignment. A 5-byte foreign
/// owner name puts that note's descriptor at offset 24, and the following
/// GNU property note at 32; four-byte framing misread the property note.
#[test]
fn eight_aligned_property_sections_frame_foreign_notes_by_eight() {
    if !elf_x86_64_host() {
        eprintln!("skipping: x86-64 ELF assembler required");
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "notes.s",
        ".section .note.gnu.property,\"a\",@note\n.p2align 3\n\
         .long 5, 8, 1\n.ascii \"ABCD\\0\"\n.byte 0,0,0,0,0,0,0\n.long 0, 0\n\
         .long 4, 16, 5\n.asciz \"GNU\"\n.long 0xc0000002, 4, 3, 0\n\
         .text\n.globl _start\n_start: ret\n\
         .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let exe = t.path("image");
    output_ok(
        Command::new(bald_executable())
            .env("BALD_CACHE", "off")
            .arg("-o")
            .arg(&exe)
            .arg(&object),
        "link 8-aligned property notes",
    );
    let text = notes(&exe);
    assert!(text.contains("x86 feature: IBT, SHSTK"), "{text}");
}

fn symbols(path: &std::path::Path) -> Vec<(String, String)> {
    let output = Command::new("nm").arg(path).output().unwrap();
    let mut rows: Vec<(String, String)> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            (fields.len() == 3).then(|| (fields[2].to_owned(), fields[0].to_owned()))
        })
        .collect();
    rows.sort();
    rows
}

/// LLD resolves an output-section offset of -1 to the section's end at the
/// time it is evaluated (`SectionBase::getOffset`). The ld.lld personality
/// tested that sentinel against the all-ones address, so it matched only a
/// section at address zero; `ADDR(.data) - 1` must be compared as an offset.
#[test]
fn lld_section_offset_minus_one_is_compared_in_the_offset_domain() {
    if !elf_x86_64_host() {
        eprintln!("skipping: x86-64 ELF assembler required");
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "data.s",
        ".text\n.globl _start\n_start: .fill 32, 1, 0x90\n.data\n.quad 1\n\
         .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let script = t.path("end.ld");
    std::fs::write(
        &script,
        "SECTIONS {\n  . = 0x10000;\n  .text : { *(.text) }\n\
         .data : { *(.data) }\n  outside = ADDR(.data) - 1;\n\
         outside_text = ADDR(.text) - 1;\n  plus = ADDR(.data) + 0xffffffffffffffff;\n\
         outside_abs = ABSOLUTE(ADDR(.data) - 1);\n  below = ADDR(.data) - 2;\n}\n",
    )
    .unwrap();
    let mut outputs = Vec::new();
    for reference in [false, true] {
        let exe = t.path(if reference { "lld" } else { "bald" });
        let mut command = if reference {
            Command::new(bald_test_support_lld::reference_lld_path(
                bald_test_support_lld::Flavor::LdLld,
            ))
        } else {
            let mut command = Command::new(bald_executable());
            command.env("BALD_CACHE", "off").args(["-flavor", "gnu"]);
            command
        };
        output_ok(
            command
                .arg("-T")
                .arg(&script)
                .arg(&object)
                .arg("-o")
                .arg(&exe),
            "link section-end sentinels",
        );
        outputs.push(symbols(&exe));
    }
    assert_eq!(outputs[0], outputs[1]);
    assert!(
        outputs[1].contains(&("outside".to_owned(), "0000000000010028".to_owned())),
        "{:?}",
        outputs[1]
    );
}
