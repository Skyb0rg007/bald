use bald_archive_extract::IdState;
use bald_archive_providers::Symbols;
use bald_pe_extract_scan::{events::Reads, providers::Providers, walk};
use bald_pe_extract_types::{ArchiveSymbols, names::ArchiveNames};
use std::{path::PathBuf, sync::Arc};

fn selected(local_slot: usize, enabled: bool) -> Vec<u64> {
    let paths: Vec<PathBuf> = ["use.o", "local.o", "import.a", "later.o"].into_iter().map(Into::into).collect();
    let mut names = ArchiveNames::default();
    let public = names.intern(b"value");
    let indirect = names.intern(b"__imp_value");
    let summaries = [
        Arc::new(ArchiveSymbols { undefined: vec![public], ..Default::default() }),
        Arc::new(ArchiveSymbols { defined: vec![public], ..Default::default() }),
    ];
    let slots = [0, local_slot];
    let index = [None, Some((2, 10))];
    let archives = [(
        2,
        bald_pe_extract_types::CachedArchive {
            index: vec![(b"__imp_value".as_slice(), 10)],
            members: vec![],
            names: vec![],
            lazy_object: false,
            sorted_index: false,
        },
    )]
    .into_iter()
    .collect();
    let mut providers =
        Providers::new(&paths, &Default::default(), &archives, &names, &summaries, &slots, &index).unwrap();
    if enabled {
        providers.auto_imports(bald_pe_extract_types::auto_import::aliases(&mut names), &index);
    }
    let reads =
        Reads::new(&providers, &summaries, (&slots, &[], &slots, 2), &Symbols::default(), &[(public, false)], &[]);
    let mut selected = Vec::new();
    walk::extend(
        IdState::new(2).unwrap(),
        reads,
        |id| providers.resolve(id, &index),
        |(_, offset), _, _| {
            selected.push(offset);
            Ok(Symbols { defined: vec![indirect], undefined: vec![] })
        },
        |member, id| providers.arrival(id, member.0),
    )
    .unwrap();
    selected
}

#[test]
fn an_import_selected_before_a_later_definition_stays_loaded() {
    assert_eq!(selected(3, true), [10]);
}

#[test]
fn a_definition_before_the_import_library_prevents_auto_import() {
    assert!(selected(1, true).is_empty());
}

#[test]
fn disabled_auto_import_does_not_load_the_indirect_provider() {
    assert!(selected(3, false).is_empty());
}

fn archive_provider(import_slot: usize, direct_slot: usize, reference_slot: usize) -> (usize, u64) {
    let paths: Vec<PathBuf> = (0..4).map(|i| format!("input{i}").into()).collect();
    let mut names = ArchiveNames::default();
    let public = names.intern(b"value");
    let indirect = names.intern(b"__imp_value");
    let index = [Some((direct_slot, 20)), Some((import_slot, 10))];
    let mut archives = std::collections::HashMap::<usize, Vec<(&[u8], u64)>>::new();
    archives.entry(import_slot).or_default().push((b"__imp_value", 10));
    archives.entry(direct_slot).or_default().push((b"value", 20));
    let archives = archives
        .into_iter()
        .map(|(slot, index)| {
            (
                slot,
                bald_pe_extract_types::CachedArchive {
                    index,
                    members: vec![],
                    names: vec![],
                    lazy_object: false,
                    sorted_index: false,
                },
            )
        })
        .collect();
    let summaries = [Arc::new(ArchiveSymbols { undefined: vec![public], ..Default::default() })];
    let slots = [reference_slot];
    let mut providers =
        Providers::new(&paths, &Default::default(), &archives, &names, &summaries, &slots, &index).unwrap();
    providers.auto_imports(bald_pe_extract_types::auto_import::aliases(&mut names), &index);
    let reads =
        Reads::new(&providers, &summaries, (&slots, &[], &slots, 1), &Symbols::default(), &[(public, false)], &[]);
    let mut selected = Vec::new();
    walk::extend(
        IdState::new(2).unwrap(),
        reads,
        |id| providers.resolve(id, &index),
        |member, _, _| {
            selected.push(member);
            Ok(Symbols { defined: vec![if member.1 == 10 { indirect } else { public }], undefined: vec![] })
        },
        |member, id| providers.arrival(id, member.0),
    )
    .unwrap();
    assert_eq!(selected.len(), 1);
    selected[0]
}

#[test]
fn an_earlier_import_library_precedes_a_later_regular_archive() {
    assert_eq!(archive_provider(1, 3, 0), (1, 10));
}

#[test]
fn an_earlier_regular_archive_precedes_an_import_library() {
    assert_eq!(archive_provider(3, 1, 0), (1, 20));
}

#[test]
fn a_direct_definition_in_the_same_archive_precedes_auto_import() {
    assert_eq!(archive_provider(2, 2, 0), (2, 20));
}

#[test]
fn a_backward_regular_archive_does_not_hide_a_later_import() {
    assert_eq!(archive_provider(3, 0, 1), (3, 10));
}
