#![cfg(target_os = "linux")]
//! `.note.mix` inputs of type NOTE and PROGBITS: GNU ld 2.44 keeps one
//! output section per type, LLD merges them into one PROGBITS section.

use bald_test_support_host_tools::asm_links::AsmLinks;

const NOTE: &str = ".long 4,4,7\n.asciz \"TAG\"\n.long 17\n";

/// The sorted (type, size) of each `.note.mix` output section.
fn note_sections(t: &AsmLinks) -> Vec<(String, u64)> {
    let mut rows: Vec<(String, u64)> = t
        .readelf("-SW")
        .lines()
        .filter(|line| line.contains(".note.mix "))
        .map(|line| {
            let fields: Vec<&str> = line.rsplit(']').next().unwrap().split_whitespace().collect();
            (fields[1].to_owned(), u64::from_str_radix(fields[4], 16).unwrap())
        })
        .collect();
    rows.sort();
    rows
}

/// One object holding both types under one name is made by renaming two
/// sections in its string table. 2,200 filler sections exercise the parallel
/// chunk packer and its overflow name table.
#[test]
fn note_payloads_do_not_cover_progbits_of_the_same_name() {
    let Some(t) = AsmLinks::ready(&["clang", "readelf"], true) else { return };
    let note = t.obj("note", &format!(".section .note.mix,\"a\",@note\n{NOTE}"));
    let ordinary = t.obj("ordinary", ".section .note.mix,\"a\",@progbits\n.long 23\n");
    let both =
        t.obj("both", &format!(".section .note.one,\"a\",@note\n{NOTE}.section .note.two,\"a\",@progbits\n.long 23\n"));
    let mut bytes = std::fs::read(t.path(&both)).unwrap();
    for name in [b".note.one", b".note.two"] {
        while let Some(at) = bytes.windows(name.len()).position(|window| window == name) {
            bytes[at..at + name.len()].copy_from_slice(b".note.mix");
        }
    }
    std::fs::write(t.path(&both), bytes).unwrap();
    let filler: String = (0..2200).map(|i| format!(".section .filler{i},\"a\"\n.byte 0\n")).collect();
    let filler = t.obj("filler", &filler);
    let gnu = vec![("NOTE".to_owned(), 20), ("PROGBITS".to_owned(), 4)];
    let lld = vec![("PROGBITS".to_owned(), 24)];
    for (pair, expected) in t.pairs().iter().zip([gnu, lld]) {
        for partial in [false, true] {
            let mixes: [&[&str]; 4] = [
                &[&note, &ordinary],
                &[&ordinary, &note],
                &[&both],
                &[&both, &filler, &filler, &filler, &filler, &filler],
            ];
            for inputs in mixes {
                for linker in pair {
                    let flags: &[&str] = if partial { &["-r"] } else { &[] };
                    t.link_ok(linker, &[&["entry.o"], inputs, flags].concat());
                    assert_eq!(note_sections(&t), expected, "{} {inputs:?} partial={partial}", linker.display());
                }
            }
        }
    }
}
