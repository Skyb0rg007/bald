use bald_elf64_view::Elf64View;
use bald_input_cache_types::SectionCopyRecord;
use bald_input_types::SectionId;
use bald_relink_lazy_layout::shape::build;
use std::process::Command;

fn input() -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("test.s"), ".text\n.globl foo\nfoo: ret\n.data\n.quad foo\n.fill 64,1,7\n.section .data.other,\"aw\",@progbits\n.fill 16,1,9\n.section .note.GNU-stack,\"\",@progbits\n").unwrap();
    assert!(
        Command::new("clang")
            .current_dir(dir.path())
            .args(["-c", "test.s", "-o", "test.o"])
            .status()
            .unwrap()
            .success()
    );
    std::fs::read(dir.path().join("test.o")).unwrap()
}
fn jobs(data: &[u8]) -> Vec<SectionCopyRecord> {
    let view = Elf64View::parse(data).unwrap();
    view.sections()
        .enumerate()
        .filter(|(_, s)| view.section_name(*s) == Some(b".data"))
        .map(|(i, s)| SectionCopyRecord::new(SectionId::from_usize_unchecked(i), 4096, s.size()))
        .collect()
}
#[test]
fn structural_changes_are_rejected_and_applied_fields_are_never_copied() {
    let data = input();
    let jobs = jobs(&data);
    let old = build(&data, &jobs).unwrap();
    assert_eq!(old.copies.len(), 1);
    let at = old.copies[0].source.start;
    let mut body = data.clone();
    body[at] ^= 3;
    assert_eq!(old.hash, build(&body, &jobs).unwrap().hash);
    let mut window = data.clone();
    window[at - 1] ^= 1;
    assert_eq!(old.hash, build(&window, &jobs).unwrap().hash);
    let view = Elf64View::parse(&data).unwrap();
    for (name, offset) in [
        (b".text".as_slice(), 0),
        (b".rela.data", 16),
        (b".symtab", 8),
    ] {
        let section = view
            .sections()
            .find(|s| view.section_name(*s) == Some(name))
            .unwrap();
        let mut changed = data.clone();
        changed[section.file_range(data.len()).unwrap().start + offset] ^= 1;
        assert_ne!(old.hash, build(&changed, &jobs).unwrap().hash);
    }
    let mut resized = data.clone();
    resized.push(0);
    assert_ne!(old.hash, build(&resized, &jobs).unwrap().hash);
}
#[test]
fn duplicate_placements_and_out_of_bounds_relocations_cannot_create_a_patch() {
    let data = input();
    let mut jobs = jobs(&data);
    jobs.push(SectionCopyRecord::new(jobs[0].section, 8192, jobs[0].size));
    assert!(build(&data, &jobs).is_none());
    jobs.pop();
    let view = Elf64View::parse(&data).unwrap();
    let section = view
        .sections()
        .find(|s| view.section_name(*s) == Some(b".rela.data"))
        .unwrap();
    let mut changed = data.clone();
    let at = section.file_range(data.len()).unwrap().start;
    changed[at..at + 8].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(build(&changed, &jobs).is_none());
}

#[test]
fn data_aliasing_tables_and_compressed_data_are_not_eligible() {
    let original = input();
    let jobs = jobs(&original);
    let view = Elf64View::parse(&original).unwrap();
    let header = view.section_table_offset() + jobs[0].section.index() * 64;
    let symtab = view
        .sections()
        .find(|s| view.section_name(*s) == Some(b".symtab"))
        .unwrap()
        .file_range(original.len())
        .unwrap();
    let mut alias = original.clone();
    alias[header + 24..header + 32].copy_from_slice(&(symtab.start as u64).to_le_bytes());
    assert!(build(&alias, &jobs).is_none());
    let mut headers = original.clone();
    headers[header + 24..header + 32]
        .copy_from_slice(&(view.section_table_offset() as u64).to_le_bytes());
    assert!(build(&headers, &jobs).is_none());
    let mut compressed = original.clone();
    let flags =
        view.section(jobs[0].section.index()).unwrap().flags() | bald_elf_types::SHF_COMPRESSED;
    compressed[header + 8..header + 16].copy_from_slice(&flags.to_le_bytes());
    assert!(build(&compressed, &jobs).unwrap().copies.is_empty());
}

#[test]
fn identical_sources_with_different_copied_sections_have_distinct_fingerprints() {
    use bald_relink_lazy_layout::{Capture, Pending};
    let data = input();
    let view = Elf64View::parse(&data).unwrap();
    let capture = Capture::default();
    let mut expected = Vec::new();
    for (index, section) in view.sections().enumerate() {
        if matches!(view.section_name(section), Some(b".data" | b".data.other")) {
            let jobs = vec![SectionCopyRecord::new(
                SectionId::from_usize_unchecked(index),
                4096,
                section.size(),
            )];
            expected.push(build(&data, &jobs).unwrap().hash);
            capture.record(Pending {
                path: "input.o",
                data: &data,
                jobs,
            });
        }
    }
    assert_eq!(expected.len(), 2);
    assert_ne!(expected[0], expected[1]);
    assert_eq!(
        capture.take().iter().map(|r| r.hash).collect::<Vec<_>>(),
        expected
    );
}
