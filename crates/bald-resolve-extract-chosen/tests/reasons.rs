use bald_input_name::NameHashContext;
use bald_input_types::{FileId, GsymMeta, LazySym, LoadedFile, MemberUnit};
use bald_resolve_extract_chosen::reasons::Index;
use bald_resolve_extract_queue::QueueEntry;
use bald_resolve_extract_types::WhyReferrer;
use bald_resolve_lazy_table::build_lazy_table;

#[test]
fn reports_use_definition_order_and_index_new_references_between_pops() {
    let context = NameHashContext::default();
    let names: [&[u8]; 3] = [b"f0", b"f1", b"f2"];
    let symbols = names.map(LazySym::StrongDef);
    let metadata: Vec<_> = names
        .iter()
        .map(|name| GsymMeta {
            len: name.len() as u32,
            flags: 0,
            h: bald_input_name::name_bytes_hash(name),
            c: bald_input_name::name_confirm(context.keys(), name),
        })
        .collect();
    let units = [
        MemberUnit {
            grouped: false.into(),
            has_deplibs: false,
            name: "lib.a(def.o)",
            archive_name_len: 5,
            rank: 0,
            read_until: Default::default(),
            data: &[],
            syms: &symbols,
            meta: &metadata,
        },
        MemberUnit {
            grouped: false.into(),
            has_deplibs: false,
            name: "lib.a(ref.o)",
            archive_name_len: 5,
            rank: 0,
            read_until: Default::default(),
            data: &[],
            syms: &[],
            meta: &[],
        },
    ];
    let files = units.each_ref().map(LoadedFile::Lazy);
    let table = build_lazy_table(context.keys(), &files, &[(&metadata, 3), (&[], 0)]);
    let entries: Vec<_> = names
        .iter()
        .map(|name| table.entry_by_name(context.keys(), name))
        .collect();
    let mut queue = vec![
        QueueEntry::new(&table, entries[2].unwrap(), false),
        QueueEntry::new(&table, entries[1].unwrap(), false),
    ];
    let mut causes = vec![
        (names[2], WhyReferrer::CommandLine),
        (names[1], WhyReferrer::File(FileId::from_u32(1))),
    ];
    let mut index = Index::default();
    let syms = (&symbols[..], &metadata[..], &entries[..]);
    let mut causal = bald_resolve_extract_chosen::Chosen::default();
    causal.causal_only = true;
    let mut private_causes = causes.clone();
    private_causes[1].1 = WhyReferrer::File(FileId::from_u32(0));
    let member_symbols = |_| Some(syms);
    let raw = causal.extraction_cause(&table, 0, &member_symbols, (&queue, &private_causes), 0);
    assert_eq!(raw.unwrap().0, names[2]);
    assert!(
        causal.reasons.is_none(),
        "private history must not build report indices"
    );
    causal.causal_only = false;
    let rendered =
        causal.extraction_cause(&table, 0, &member_symbols, (&queue, &private_causes), 0);
    assert_eq!(rendered.unwrap().0, names[1]);
    assert!(causal.reasons.is_some());
    assert_eq!(
        index
            .cause(&table, 0, syms, &queue, &causes, (0, true, usize::MAX))
            .unwrap()
            .0,
        names[2]
    );
    assert_eq!(
        index
            .cause(&table, 0, syms, &queue, &causes, (1, true, usize::MAX))
            .unwrap()
            .0,
        names[1]
    );
    queue.push(QueueEntry::new(&table, entries[0].unwrap(), false));
    causes.push((names[0], WhyReferrer::File(FileId::from_u32(1))));
    assert_eq!(
        index
            .cause(&table, 0, syms, &queue, &causes, (1, true, usize::MAX))
            .unwrap()
            .0,
        names[0]
    );
    index.clear();
    queue.truncate(1);
    causes.truncate(1);
    assert_eq!(
        index
            .cause(&table, 0, syms, &queue, &causes, (1, true, usize::MAX))
            .unwrap()
            .0,
        names[2]
    );
    queue.push(QueueEntry::new(&table, entries[2].unwrap(), false));
    causes.push((names[2], WhyReferrer::File(FileId::from_u32(1))));
    let gnu = index
        .cause(&table, 0, syms, &queue, &causes, (1, false, usize::MAX))
        .unwrap();
    assert!(matches!(gnu.1, WhyReferrer::CommandLine));
    let lld = index
        .cause(&table, 0, syms, &queue, &causes, (1, true, usize::MAX))
        .unwrap();
    assert!(matches!(lld.1, WhyReferrer::File(_)));
}
