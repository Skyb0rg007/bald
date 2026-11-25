#![cfg(target_os = "linux")]

use bald_gc_state::report::collected_sections;
use bald_input_parse::parse_object;
use bald_input_storage::LinkStorage;
use bald_input_types::FileRef;
use std::process::Command;

/// GNU ld 2.42's `elf_gc_sweep` reports a collected section only
/// when `o->size != 0`, so the empty `.text`, `.data` and `.bss` every
/// assembler output carries are never named; LLD 23 names every collected
/// section, empty ones included.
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
