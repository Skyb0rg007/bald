//! Audit 34 (round 2): `--print-gc-sections` report contents.
#![cfg(target_os = "linux")]

use bald_gc_state::report::collected_sections;
use bald_input_parse::parse_object;
use bald_input_storage::LinkStorage;
use bald_input_types::FileRef;
use std::process::Command;

/// Severity: wrong-output (GNU `--print-gc-sections` invents entries).
/// Status: fixed.
/// Reference: GNU ld 2.42's `elf_gc_sweep` reports a collected section only
/// when `o->size != 0`, so the empty `.text`, `.data` and `.bss` every
/// assembler output carries are never named; LLD 23 names every collected
/// section, empty ones included.
/// Repro: `ld --gc-sections --print-gc-sections a.o` where `a.o` has a dead
/// `.text.dead`; bald also printed `removing unused section '.text'`,
/// `'.data'` and `'.bss'` (end to end:
/// crates/bald/tests/elf_options_output/textual_reports.rs::gnu_print_gc_sections_skips_empty_sections).
/// Offending function: `bald_gc_state::report::collected_sections`.
#[test]
fn gnu_report_skips_empty_collected_sections() {
    if !Command::new("as").arg("--version").output().is_ok_and(|out| out.status.success()) {
        eprintln!("skipping: no as");
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("a.s");
    let object = temp.path().join("a.o");
    std::fs::write(&source, ".section .text.dead,\"ax\"\ndead: ret\n").unwrap();
    assert!(Command::new("as").arg(&source).arg("-o").arg(&object).status().unwrap().success());
    let bytes = std::fs::read(&object).unwrap();
    let storage = LinkStorage::new();
    let files: Vec<FileRef<'_>> = vec![&*parse_object(&storage, "a.o", &bytes).unwrap()];
    let sections = &files[0].sections;
    let collected: Vec<bool> = sections
        .iter()
        .map(|section| {
            let name = files[0].section_name(section);
            [&b".text"[..], b".data", b".bss", b".text.dead"].contains(&name)
        })
        .collect();
    let before = [None];
    let after = [Some(collected)];
    let report = |gnu: bool| {
        let mut out = Vec::new();
        collected_sections(&files, (&before, &after), &[], gnu, &mut out).unwrap();
        String::from_utf8(out).unwrap()
    };
    assert_eq!(report(true), "bald: removing unused section '.text.dead' in file 'a.o'\n");
    assert_eq!(
        report(false),
        "removing unused section a.o:(.text)\n\
         removing unused section a.o:(.data)\n\
         removing unused section a.o:(.bss)\n\
         removing unused section a.o:(.text.dead)\n",
        "LLD names every collected section, including empty sections"
    );
}
