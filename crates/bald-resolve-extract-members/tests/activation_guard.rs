use bald_input_name::{NameHashContext, name_confirm};
use bald_input_types::{GsymMeta, LazySym, LoadedFile, MemberUnit};
use bald_resolve_extract_members::metadata::conditional_definitions;
use bald_resolve_extract_members::{MemberResolver, resolve_lazy_members};
use bald_resolve_extract_shadows::DsoShadows;
use bald_resolve_lazy_table::build_lazy_table;
use bald_resolve_types::name_hash;

#[test]
fn activation_guard_retains_lto_group_and_default_version_collisions() {
    let context = NameHashContext::default();
    let keys = context.keys();
    let first = [LazySym::StrongDef(b"collision"), LazySym::Def(b"weak"), LazySym::Common(b"common")];
    let last = [
        LazySym::StrongDef(b"collision"),
        LazySym::Def(b"weak"),
        LazySym::Common(b"common"),
        LazySym::StrongDef(b"unique"),
    ];
    let versioned = [LazySym::StrongDef(b"versioned@@V1")];
    let metadata = |names: &[&[u8]]| {
        names
            .iter()
            .map(|name| GsymMeta {
                h: name_hash(name),
                c: name_confirm(keys, name),
                len: name.len() as u32,
                flags: if name.windows(2).any(|part| part == b"@@") { GsymMeta::DEFAULT_VERSION } else { 0 },
            })
            .collect::<Vec<_>>()
    };
    let a = metadata(&[b"collision", b"weak", b"common"]);
    let b = metadata(&[b"collision", b"weak", b"common", b"unique"]);
    let c = metadata(&[b"versioned@@V1"]);
    let member = |syms, meta| MemberUnit {
        grouped: false.into(),
        has_deplibs: false,
        name: "lib.a(member)",
        archive_name_len: 5,
        rank: 2,
        read_until: Default::default(),
        data: &[],
        syms,
        meta,
    };
    let members = [member(&first[..], &a[..]), member(&last[..], &b[..]), member(&versioned[..], &c[..])];
    let files = members.each_ref().map(LoadedFile::Lazy);
    let lazy_metadata = [(&a[..], 3), (&b[..], 4), (&c[..], 1)];
    let table = build_lazy_table(keys, &files, &lazy_metadata);
    let key = table.entry_by_name(keys, b"collision").unwrap().key();
    let mut shadows = DsoShadows::default();
    shadows.conditional(&table, table.entry_by_name(keys, b"unique").unwrap(), 0, true);
    shadows.lto_objects = 0..1;
    shadows.codegen.insert(key);
    let resolved = resolve_lazy_members(
        &files,
        MemberResolver {
            name_hash_keys: keys,
            lazy_metadata: &lazy_metadata,
            lazy: &table,
            rename: &|_| None,
            has_wrap: false,
            shadows: &shadows,
        },
    );
    // Race the first lazy lookup, then revisit its populated cache through
    // the activation preflight. Every caller must receive the same entries.
    let barrier = std::sync::Barrier::new(8);
    std::thread::scope(|scope| {
        let resolved = &resolved;
        let barrier = &barrier;
        let handles: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(move || {
                    barrier.wait();
                    let entries = resolved.member(1);
                    (
                        entries.as_ptr() as usize,
                        entries.iter().map(|entry| entry.map(|entry| entry.key())).collect::<Vec<_>>(),
                    )
                })
            })
            .collect();
        let results: Vec<_> = handles.into_iter().map(|handle| handle.join().unwrap()).collect();
        assert!(results.iter().all(|result| result == &results[0]));
        assert_eq!(
            results[0].1,
            [b"collision".as_slice(), b"weak", b"common", b"unique"]
                .map(|name| Some(table.entry_by_name(keys, name).unwrap().key()))
        );
    });
    assert!(!conditional_definitions(&[true, false, false], &shadows));
    assert!(conditional_definitions(&[false, true, false], &shadows));
    let mut later = DsoShadows::default();
    later.conditional(&table, table.entry_by_name(keys, b"unique").unwrap(), 2, true);
    // A retained later library can close a backward archive fallback, so
    // selecting its provider still needs chronological replay.
    assert!(conditional_definitions(&[false, true, false], &later));
    assert!(!conditional_definitions(&[false, false, false], &later));
    let unique = table.entry_by_name(keys, b"unique").unwrap().key();
    assert_eq!(later.selected_later_boundary(&[false, true, false]), Some(2));
    assert!(!later.later_selected_reference(&[false, true, false], unique, 1));
    assert!(!later.later_selected_reference(&[false, true, false], unique, 2));
    assert!(later.later_selected_reference(&[false, true, false], unique, 3));
    assert!(!later.later_selected_reference(&[false, false, false], unique, 3));
    // An unrelated conservative key does not exclude a distinct later provider's chronology.
    let mut conservative = later.clone();
    conservative.conditional(&table, table.entry_by_name(keys, b"collision").unwrap(), 0, true);
    assert!(conditional_definitions(&[false, true, false], &conservative));
    assert_eq!(conservative.selected_later_boundary(&[false, true, false]), Some(2));
    assert!(conservative.later_selected_reference(&[false, true, false], unique, 3));
    // A real earlier archive extraction remains visible to the DSO; a later fallback does not.
    let mut chosen = bald_resolve_extract_chosen::Chosen::in_scan_order(&table, files.len());
    assert!(
        bald_resolve_extract_members::metadata::live_before_library(&files, &[false, true, false], &chosen, &table, 2)
            [1]
    );
    chosen.visits_mut().unwrap()[1] = table.order().boundary(files.len(), None);
    assert!(
        !bald_resolve_extract_members::metadata::live_before_library(&files, &[false, true, false], &chosen, &table, 2)
            [1]
    );

    for registrations in [[true, false], [false, true]] {
        let mut merged = DsoShadows::default();
        for unaliased in registrations {
            merged.conditional(&table, table.entry_by_name(keys, b"unique").unwrap(), 0, unaliased);
        }
        assert!(conditional_definitions(&[false, false, false], &merged));
    }
    // Group and LTO activation still covers unique members after the DSO.
    let mut grouped = shadows.clone();
    grouped.activate_after_group(0, std::iter::once(key));
    assert!(conditional_definitions(&[false, true, false], &grouped));
    // Same-archive compact providers omit non-winning definitions. Keep
    // replay conservatively for strong, weak and COMMON duplicate names.
    for name in [b"collision".as_slice(), b"weak", b"common"] {
        let entry = table.entry_by_name(keys, name).unwrap();
        assert!(entry.dup());
        let mut ambiguous = DsoShadows::default();
        ambiguous.conditional(&table, entry, 0, true);
        assert!(conditional_definitions(&[false, true, false], &ambiguous));
    }
    // A default-version provider can have a unique base-name ordinal.
    // The producer still marks its entire input as aliased/conservative.
    let alias = table.entry_by_name(keys, b"versioned").unwrap();
    assert!(!alias.dup() && !alias.multi());
    let mut seeds: Vec<_> = (0..files.len()).map(|_| bald_resolve_extract_seed_inputs::FileSeed::default()).collect();
    seeds[0].codegen_shadows.push((alias, false));
    let aliased =
        bald_resolve_extract_seeds::shadows::dso_shadows(keys, &table, &files, &seeds, (0..1, &[]), &|_| None);
    assert!(conditional_definitions(&[false, false, false], &aliased));
}
