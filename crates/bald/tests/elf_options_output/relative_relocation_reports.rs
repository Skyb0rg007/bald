#![cfg(target_os = "linux")]
//! `-z report-relative-reloc` beside GNU ld 2.44, with and without
//! `-z pack-relative-relocs`.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_host_tools::gnu_ld;
use std::collections::BTreeSet;

const SHT_RELR: u32 = 19;

/// The addresses the image's RELR section relocates.
fn relr_offsets(image: &Image, bits: u64) -> BTreeSet<u64> {
    let word = bits / 8;
    let section = image.sections.iter().find(|section| section.kind == SHT_RELR).expect("no RELR section");
    let (mut addresses, mut base) = (BTreeSet::new(), 0);
    for entry in image.contents(section).chunks(word as usize) {
        let entry = entry.iter().rev().fold(0u64, |value, &byte| value << 8 | u64::from(byte));
        if entry & 1 == 1 {
            addresses.extend((1..bits).filter(|bit| entry >> bit & 1 == 1).map(|bit| base + (bit - 1) * word));
            base += (bits - 1) * word;
        } else {
            addresses.insert(entry);
            base = entry + word;
        }
    }
    addresses
}

/// Each relative relocation is reported against its symbol and section,
/// with an addend only for RELA (x86-64); packed, the reported offsets are
/// the RELR ones.
#[test]
fn relative_relocation_reports_name_targets_and_relr_offsets() {
    let Some(t) = AsmLinks::ready(&["clang"], true) else { return };
    for (bits, target, word, emulation) in
        [(64, "x86_64-linux-gnu", ".quad", "elf_x86_64"), (32, "i386-linux-gnu", ".long", "elf_i386")]
    {
        let align = if bits == 64 { 3 } else { 2 };
        let object = t.obj_for(
            &format!("rel{bits}"),
            target,
            &[],
            &format!(
                ".data\n.p2align {align}\n.globl ptr\nptr: {word} target+7\n{word} target+19\n\
                 .globl target\n.hidden target\ntarget: {word} 0\n"
            ),
        );
        for linker in [gnu_ld(), t.bald("ld.bfd")] {
            for packed in [false, true] {
                let mut args = vec!["-m", emulation, "-shared", "-z", "report-relative-reloc"];
                if packed {
                    args.extend(["-z", "pack-relative-relocs"]);
                }
                args.push(&object);
                let result = t.link_to(&linker, "rel.so", &args, false);
                let text = String::from_utf8_lossy(&[result.stdout, result.stderr].concat()).into_owned();
                assert!(result.status.success(), "{} {args:?}:\n{text}", linker.display());
                let lines: Vec<&str> = text.lines().filter(|line| line.contains("RELATIVE (offset:")).collect();
                assert_eq!(lines.len(), 2, "{} {args:?}:\n{text}", linker.display());
                for line in &lines {
                    assert!(line.contains("against 'target' for section '.data'"), "{line}");
                    assert_eq!(line.contains("addend:"), bits == 64, "{line}");
                }
                if packed {
                    let reported: BTreeSet<u64> = lines
                        .iter()
                        .map(|line| {
                            let hex = line.split("offset: 0x").nth(1).unwrap();
                            let digits: String = hex.chars().take_while(char::is_ascii_hexdigit).collect();
                            u64::from_str_radix(&digits, 16).unwrap()
                        })
                        .collect();
                    assert_eq!(reported, relr_offsets(&Image::read(&t.path("rel.so")), bits), "{text}");
                }
            }
        }
    }
}
