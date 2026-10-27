#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
//! Decoders read only from the record that encloses them, framed as the
//! reference linkers frame it (D11).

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
