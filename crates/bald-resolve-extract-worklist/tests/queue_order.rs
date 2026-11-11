use bald_input_name::NameHashContext;
use bald_input_types::{GsymMeta, LazySym, LoadedFile, MemberUnit};
use bald_resolve_extract_queue::QueueEntry;
use bald_resolve_extract_seed_inputs::FileSeed;
use bald_resolve_extract_shadows::DsoShadows;
use bald_resolve_extract_types::WhyReferrer;
use bald_resolve_extract_worklist::{HeldReferences, queue_file_seeds};
use bald_resolve_lazy_table::build_lazy_table;
use bald_resolve_types::{name_confirm, name_hash};

#[test]
fn serial_and_parallel_merges_preserve_order_causes_and_held_libraries() {
    let context = NameHashContext::default();
    let keys = context.keys();
    let names: [&[u8]; 3] = [b"first", b"held", b"last"];
    let metadata: Vec<_> = names
        .iter()
        .map(|name| GsymMeta { len: name.len() as u32, flags: 0, h: name_hash(name), c: name_confirm(keys, name) })
        .collect();
    let symbols = names.map(LazySym::StrongDef);
    let member = MemberUnit {
        grouped: false.into(),
        has_deplibs: false,
        name: "archive(member)",
        archive_name_len: 0,
        rank: 0,
        read_until: Default::default(),
        data: &[],
        syms: &symbols,
        meta: &metadata,
    };
    let lazy = build_lazy_table(keys, &[LoadedFile::Lazy(&member)], &[(&metadata, 3)]);
    let entries = names.map(|name| lazy.entry_by_name(keys, name).unwrap());
    // The larger case crosses the production parallel-merge threshold.
    for count in [4, 32_768] {
        let seeds: Vec<_> = (0..3)
            .map(|index| {
                let count = if index == 1 { 1 } else { count };
                FileSeed {
                    queue: vec![QueueEntry::new(&lazy, entries[index], false); count],
                    names: vec![names[index]; count],
                    as_needed: index == 1,
                    ..FileSeed::default()
                }
            })
            .collect();
        let held = [HeldReferences { library: 1, seed: &seeds[1] }];
        for want_why in [false, true] {
            let mut queue = Vec::new();
            let mut causes = Vec::new();
            queue_file_seeds(
                &seeds,
                &DsoShadows::default(),
                &Default::default(),
                &lazy,
                want_why,
                &held,
                &mut queue,
                &mut causes,
            );
            assert_eq!(queue.len(), count * 2);
            assert_eq!(causes.len(), if want_why { queue.len() } else { 0 });
            for (index, entry) in queue.iter().enumerate() {
                let file = if index < count { 0 } else { 2 };
                assert_eq!(entry.entry.key(), entries[file].key());
                if want_why {
                    let (name, referrer) = causes[index];
                    assert_eq!(name, names[file]);
                    assert!(matches!(referrer, WhyReferrer::File(id) if id.index() == file));
                }
            }
        }
    }
}

#[test]
fn expression_at_a_dso_boundary_is_queued_independently_of_its_held_references() {
    let context = NameHashContext::default();
    let keys = context.keys();
    let metadata = [GsymMeta { len: 4, flags: 0, h: name_hash(b"hook"), c: name_confirm(keys, b"hook") }];
    let symbols = [LazySym::StrongDef(b"hook")];
    let member = MemberUnit {
        grouped: false.into(),
        has_deplibs: false,
        name: "a.a(member)",
        archive_name_len: 0,
        rank: 0,
        read_until: Default::default(),
        data: &[],
        syms: &symbols,
        meta: &metadata,
    };
    let lazy = build_lazy_table(keys, &[LoadedFile::Lazy(&member)], &[(&metadata, 1)]);
    let entry = lazy.entry_by_name(keys, b"hook").unwrap();
    let ordinary = QueueEntry::new(&lazy, entry, false);
    let expression = QueueEntry { expression: true, ..ordinary };
    let shadows = DsoShadows::default();
    for keep_library in [false, true] {
        let seeds = [FileSeed {
            queue: if keep_library { vec![ordinary, expression] } else { vec![expression] },
            dso: true,
            as_needed: true,
            ..FileSeed::default()
        }];
        let held = bald_resolve_extract_worklist::hold_as_needed_libraries((&shadows, &lazy), &seeds);
        assert_eq!(held.len(), usize::from(keep_library));
        let mut queue = Vec::new();
        queue_file_seeds(&seeds, &shadows, &Default::default(), &lazy, false, &held, &mut queue, &mut Vec::new());
        assert_eq!(queue.len(), 1);
        assert!(queue[0].expression);
        assert!(!bald_resolve_extract_worklist::held::keeps(&lazy, &expression, &Default::default()));
    }
}
