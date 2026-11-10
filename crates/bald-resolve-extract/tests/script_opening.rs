mod group_demand_cache;
mod script_opening_fixture;
use bald_input_materialize::materialize_raw;
use bald_input_storage::LinkStorage;
use bald_input_types::{LazySym, LtoUnit, RawInput};
use bald_resolve_extract::select_live_pipelined;
use bald_resolve_extract_types::Roots;
use bald_resolve_extract_types::Selection;
use bald_resolve_extract_types::expressions::{Plan, Read};

fn selected(inputs: &[(&[LazySym<'_>], bool)], at: usize, lld: bool) -> Vec<bool> {
    select(inputs, at, lld, false).live
}
fn select(inputs: &[(&[LazySym<'_>], bool)], at: usize, lld: bool, external: bool) -> Selection {
    select_mode(inputs, at, lld, usize::from(external))
}
fn select_mode(inputs: &[(&[LazySym<'_>], bool)], at: usize, lld: bool, mode: usize) -> Selection {
    select_scope(inputs, at, lld, mode, false, false, None)
}
fn select_scope(
    inputs: &[(&[LazySym<'_>], bool)],
    at: usize,
    lld: bool,
    mode: usize,
    grouped: bool,
    inside: bool,
    event_order: Option<[u64; 2]>,
) -> Selection {
    let storage = LinkStorage::new();
    let images: Vec<_> = inputs.iter().map(|(symbols, _)| script_opening_fixture::image(symbols)).collect();
    let units: Vec<_> = inputs
        .iter()
        .zip(&images)
        .enumerate()
        .map(|(index, ((syms, lazy), data))| LtoUnit {
            read_until: 0,
            has_object_only: false,
            grouped: grouped.into(),
            name: if *lazy { "a.a(member)" } else { "regular.o" },
            archive_name_len: if *lazy { 3 } else { 0 },
            archive_offset: None,
            rank: if !grouped {
                0
            } else if index + 1 < inputs.len() {
                2
            } else {
                4
            },
            data,
            syms: Some(syms),
            meta: &[],
            lazy: *lazy,
        })
        .collect();
    let raw: Vec<_> = units.iter().map(RawInput::Lto).collect();
    let native = materialize_raw(&storage, raw, lld).unwrap();
    let definitions = [(b"xa".to_vec(), at, mode != 3)];
    let plan = Plan {
        reads: if mode == 2 {
            vec![Read { guard: None, name: "xa".into(), position: at, scan_position: at }]
        } else {
            Vec::new()
        },
        externs: if mode == 1 || mode == 4 {
            vec![Read { guard: None, name: "xa".into(), position: at, scan_position: at }]
        } else {
            Vec::new()
        },
        openings: if grouped || event_order.is_some() {
            (0..if mode == 4 { 2 } else { 1 })
                .map(|index| bald_input_script::opening::Position {
                    deferred: false,
                    index,
                    start: if inside { 0 } else { at },
                    order: event_order.map_or(2 * at as u64, |orders| orders[index]),
                    group: inside,
                })
                .collect()
        } else {
            Vec::new()
        },
        ..Default::default()
    };
    select_live_pipelined(
        &storage,
        &native,
        Roots {
            definitions: if mode == 0 || mode == 3 || mode == 4 { &definitions } else { &[] },
            expressions: Some(&plan),
            ld_lld: lld,
            ..Default::default()
        },
        None,
        None,
        None,
    )
    .unwrap()
}
#[test]
fn providers_see_only_references_before_the_script_boundary() {
    let reference = [LazySym::StrongUndef(b"xa")];
    let definition = [LazySym::StrongDef(b"xa")];
    let inputs = [(&reference[..], false), (&definition[..], true)];
    assert_eq!(selected(&inputs, 0, false), [true, true]);
    assert_eq!(selected(&inputs, 1, false), [true, false]);
    assert_eq!(selected(&inputs, 1, true), [true, true]);
    assert_eq!(selected(&inputs, 2, false), [true, true]);
}
#[test]
fn only_actually_extracted_prior_members_can_activate_a_provider() {
    let request = [LazySym::StrongUndef(b"request")];
    let member = [LazySym::StrongDef(b"request"), LazySym::StrongUndef(b"xa")];
    let definition = [LazySym::StrongDef(b"xa")];
    assert_eq!(selected(&[(&request, false), (&member, true), (&definition, true)], 2, false), [true, true, false]);
    let later = [LazySym::StrongUndef(b"xa")];
    assert_eq!(
        selected(&[(&[], false), (&member, true), (&definition, true), (&later, false)], 2, false),
        [true, false, false, true]
    );
}
#[test]
fn a_late_backward_member_reference_is_not_a_prior_reference() {
    let member = [LazySym::StrongDef(b"request"), LazySym::StrongUndef(b"xa")];
    let request = [LazySym::StrongUndef(b"request")];
    let definition = [LazySym::StrongDef(b"xa")];
    assert_eq!(selected(&[(&member, true), (&request, false), (&definition, true)], 1, false), [true, true, true]);
}

#[test]
fn implicit_extern_is_strong_only_when_it_creates_a_new_name() {
    let weak = [LazySym::WeakUndef(b"xa")];
    let definition = [LazySym::StrongDef(b"xa")];
    let inputs = [(&weak[..], false), (&definition[..], true)];
    let early = select(&inputs, 0, false, true);
    assert_eq!(early.live, [true, true]);
    assert_eq!(early.script_undefined.unwrap(), ["xa"]);
    let late = select(&inputs, 1, false, true);
    assert_eq!(late.live, [true, false]);
    assert!(late.script_undefined.unwrap().is_empty());
    let strong = [LazySym::StrongUndef(b"xa")];
    let selected = select(&[(&strong, false), (&definition, true)], 1, false, true);
    assert_eq!(selected.live, [true, true]);
    assert_eq!(selected.script_undefined.unwrap(), ["xa"]);
}
#[test]
fn extern_after_passed_archive_does_not_create_backward_demand() {
    let definition = [LazySym::StrongDef(b"xa")];
    let selected = select(&[(&[], false), (&definition, true)], 2, false, true);
    assert_eq!(selected.live, [true, false]);
    assert_eq!(selected.script_undefined.unwrap(), ["xa"]);
}
#[test]
fn extern_without_archive_keeps_binding_separate_from_its_gc_root() {
    let weak = [LazySym::WeakUndef(b"xa")];
    let definition = [LazySym::Def(b"xa")];
    let selected = select(&[(&weak, false), (&definition, false)], 1, false, true);
    assert!(selected.script_undefined.unwrap().is_empty());
    let selected = select(&[(&weak, false), (&definition, false)], 2, false, true);
    assert_eq!(selected.script_undefined.unwrap(), ["xa"]);
}

#[test]
fn extern_tags_survive_late_reference_queue_compaction() {
    let other = [LazySym::StrongDef(b"other")];
    let weak = [LazySym::WeakUndef(b"xa")];
    let request = [LazySym::StrongUndef(b"other")];
    let definition = [LazySym::StrongDef(b"xa")];
    let selected = select(&[(&other, true), (&weak, false), (&request, false), (&definition, true)], 3, false, true);
    assert_eq!(selected.live, [true, true, true, false]);
    assert!(selected.script_undefined.unwrap().is_empty());
}
#[test]
fn expression_reads_do_not_promote_an_existing_weak_undefined() {
    let weak = [LazySym::WeakUndef(b"xa")];
    let definition = [LazySym::StrongDef(b"xa")];
    let inputs = [(&weak[..], false), (&definition[..], true)];
    assert_eq!(select_mode(&inputs, 0, false, 2).live, [true, true]);
    let late = select_mode(&inputs, 1, false, 2);
    assert_eq!(late.live, [true, false]);
    assert!(late.script_undefined.is_none());
    assert_eq!(select_mode(&inputs, 1, true, 2).live, [true, true]);
}
#[test]
fn expression_lookup_does_not_extract_a_duplicate_of_an_already_defined_symbol() {
    let weak = [LazySym::WeakUndef(b"xa")];
    let definition = [LazySym::StrongDef(b"xa")];
    let inputs = [(&weak[..], false), (&definition[..], false), (&definition[..], true)];
    assert_eq!(select_mode(&inputs, 2, false, 2).live, [true, true, false]);
    assert_eq!(select_mode(&inputs, 1, false, 2).live, [true, true, false]);
}
#[test]
fn selected_member_weakness_matters_but_unselected_weakness_does_not() {
    let request = [LazySym::StrongUndef(b"request")];
    let member = [LazySym::StrongDef(b"request"), LazySym::WeakUndef(b"xa")];
    let definition = [LazySym::StrongDef(b"xa")];
    assert_eq!(
        select_mode(&[(&request, false), (&member, true), (&definition, true)], 2, false, 2).live,
        [true, true, false]
    );
    assert_eq!(
        select_mode(&[(&[], false), (&member, true), (&definition, true)], 2, false, 2).live,
        [true, false, true]
    );
}

#[test]
fn closing_group_openings_precede_the_rescan_but_outside_openings_follow_it() {
    let definition = [LazySym::StrongDef(b"xa")];
    let reference = [LazySym::StrongUndef(b"xa")];
    let inputs = [(&definition[..], true), (&reference[..], false), (&[][..], false)];
    for mode in [0, 3] {
        assert_eq!(select_scope(&inputs, 2, false, mode, true, true, None).live, [false, true, true]);
        assert_eq!(select_scope(&inputs, 2, false, mode, true, false, None).live, [true, true, true]);
    }
    let no_reference = [(&definition[..], true), (&[][..], false), (&[][..], false)];
    assert_eq!(select_scope(&no_reference, 2, false, 1, true, true, None).live, [true, true, true]);
    assert_eq!(select_scope(&no_reference, 2, false, 1, true, false, None).live, [false, true, true]);
}
#[test]
fn late_script_definitions_prevent_only_the_undefined_error_fallback() {
    let definition = [LazySym::StrongDef(b"xa")];
    let reference = [LazySym::StrongUndef(b"xa")];
    for mode in [0, 3] {
        assert_eq!(
            select_mode(&[(&definition, true), (&reference, false), (&[], false)], 2, false, mode).live,
            [false, true, true]
        );
        assert_eq!(select_mode(&[(&reference, false), (&definition, true)], 2, false, mode).live, [true, true]);
    }
}
#[test]
fn consecutive_empty_scripts_keep_original_input_order() {
    let definition = [LazySym::StrongDef(b"xa")];
    let inputs = [(&[][..], false), (&definition[..], true)];
    assert_eq!(select_scope(&inputs, 1, false, 4, false, false, Some([3, 5])).live, [true, true]);
    assert_eq!(select_scope(&inputs, 1, false, 4, false, false, Some([5, 3])).live, [true, false]);
}

#[test]
fn native_backward_fallback_is_deferred_for_pre_codegen_ir_but_not_lld() {
    use bald_input_name::{name_bytes_hash, name_confirm};
    use bald_input_types::{GsymMeta, LoadedFile};
    use bald_resolve_extract::select_raw;
    let storage = LinkStorage::new();
    let definition = [LazySym::StrongDef(b"called")];
    let reference = [LazySym::StrongUndef(b"called")];
    let images = [script_opening_fixture::image(&definition), script_opening_fixture::image(&reference)];
    let unit = |name, data, syms, meta, lazy| LtoUnit {
        read_until: 0,
        has_object_only: false,
        name,
        data,
        syms: Some(syms),
        meta,
        lazy,
        archive_name_len: if lazy { 5 } else { 0 },
        archive_offset: None,
        rank: 0,
        grouped: false.into(),
    };
    let native_units = [
        unit("lib.a(member)", images[0].as_slice(), &definition[..], &[][..], true),
        unit("caller.o", images[1].as_slice(), &reference[..], &[][..], false),
    ];
    let native = materialize_raw(&storage, native_units.iter().map(RawInput::Lto).collect(), false).unwrap();
    let native_selection = select_live_pipelined(&storage, &native, Roots::default(), None, None, None).unwrap();
    assert_eq!(native_selection.live, [true, true], "ordinary native fallback retains its provider");
    let LoadedFile::Lazy(member) = &native[0] else { panic!("native archive member expected") };
    let metadata = [GsymMeta {
        len: 6,
        flags: GsymMeta::PLUGIN_IR_SOURCE,
        h: name_bytes_hash(b"called"),
        c: name_confirm(storage.name_hash().keys(), b"called"),
    }];
    // The extraction API consumes the plugin's summary, before any backend
    // object exists. The real GCC/LLVM integration regressions cover codegen.
    let ir = unit("caller.bc", &[][..], &reference[..], &metadata[..], false);
    let backward = [RawInput::Member(member), RawInput::Lto(&ir)];
    let selected = select_raw(&storage, &backward, Roots::default()).unwrap().unwrap();
    assert_eq!(selected.live, [false, true], "IR optimization decides whether this backward reference survives");
    let forward = [RawInput::Lto(&ir), RawInput::Member(member)];
    assert_eq!(select_raw(&storage, &forward, Roots::default()).unwrap().unwrap().live, [true, true]);
    assert_eq!(
        select_raw(&storage, &backward, Roots { ld_lld: true, ..Default::default() }).unwrap().unwrap().live,
        [true, true],
        "LLD's backward archive semantics remain unchanged"
    );
}

#[test]
fn generated_native_demands_and_explicit_roots_are_distinct_from_original_ir_hints() {
    use bald_resolve_extract_types::LtoObjects;
    for lld in [false, true] {
        for actual_reference in [false, true] {
            for (forward, grouped, rescan) in
                [(false, false, false), (true, false, false), (false, true, false), (false, false, true)]
            {
                for explicit in 0..3 {
                    let storage = LinkStorage::new();
                    let definition = [LazySym::StrongDef(b"called")];
                    let reference = [LazySym::StrongUndef(b"called")];
                    let generated = if actual_reference { &reference[..] } else { &[][..] };
                    let images = [script_opening_fixture::image(&definition), script_opening_fixture::image(generated)];
                    let unit = |name, data, syms, lazy| LtoUnit {
                        read_until: 0,
                        has_object_only: false,
                        name,
                        data,
                        syms: Some(syms),
                        meta: &[],
                        lazy,
                        archive_name_len: if lazy { 5 } else { 0 },
                        archive_offset: None,
                        rank: if grouped { 2 } else { 0 },
                        grouped: grouped.into(),
                    };
                    let units = [
                        unit("lib.a(member)", &images[0][..], &definition[..], true),
                        unit("generated.o", &images[1][..], generated, false),
                    ];
                    let mut raw: Vec<_> = units.iter().map(RawInput::Lto).collect();
                    if forward {
                        raw.swap(0, 1);
                    }
                    let native = materialize_raw(&storage, raw, lld).unwrap();
                    let member_index = usize::from(forward);
                    let generated_index = usize::from(!forward);
                    if rescan {
                        let bald_input_types::LoadedFile::Lazy(member) = &native[member_index] else {
                            panic!("archive member expected")
                        };
                        member.read_until.store(u32::MAX, std::sync::atomic::Ordering::Relaxed);
                    }
                    let hints = ["called".into()];
                    let references = ["called".to_owned()];
                    let plan = Plan {
                        externs: if explicit == 2 {
                            vec![Read { guard: None, name: "called".into(), position: 0, scan_position: 0 }]
                        } else {
                            Vec::new()
                        },
                        ..Default::default()
                    };
                    let roots = Roots {
                        ld_lld: lld,
                        undefined: if explicit == 1 { &hints } else { &[] },
                        expressions: (explicit == 2).then_some(&plan),
                        lto: LtoObjects {
                            start: generated_index,
                            count: 1,
                            undefined: &hints,
                            references: &references,
                            library_rescan: rescan.then_some(2),
                            ..Default::default()
                        },
                        ..Default::default()
                    };
                    let selected = select_live_pipelined(&storage, &native, roots, None, None, None).unwrap();
                    assert!(selected.live[generated_index]);
                    assert_eq!(
                        selected.live[member_index],
                        lld || actual_reference || explicit != 0,
                        "lld={lld}, actual={actual_reference}, forward={forward}, group={grouped}, rescan={rescan}, explicit={explicit}"
                    );
                }
            }
        }
    }
}

#[test]
fn completed_original_ir_demand_seeds_the_gnu_rescan_after_codegen_removes_its_reference() {
    use bald_resolve_extract_types::LtoObjects;
    let storage = LinkStorage::new();
    let definition = [LazySym::StrongDef(b"called")];
    let images = [script_opening_fixture::image(&definition), script_opening_fixture::image(&[])];
    let units: Vec<_> = images
        .iter()
        .enumerate()
        .map(|(index, data)| LtoUnit {
            read_until: 0,
            has_object_only: false,
            name: if index == 0 { "lib.a(member)" } else { "generated.o" },
            data,
            syms: Some(if index == 0 { &definition[..] } else { &[] }),
            meta: &[],
            lazy: index == 0,
            archive_name_len: if index == 0 { 5 } else { 0 },
            archive_offset: None,
            rank: 0,
            grouped: false.into(),
        })
        .collect();
    let native = materialize_raw(&storage, units.iter().map(RawInput::Lto).collect(), false).unwrap();
    let bald_input_types::LoadedFile::Lazy(member) = &native[0] else { panic!("archive member expected") };
    member.read_until.store(u32::MAX, std::sync::atomic::Ordering::Relaxed);
    let hints = ["called".into()];
    let completed = Default::default();
    let roots = Roots {
        lto: LtoObjects {
            ir: Some(&completed),
            start: 1,
            count: 1,
            undefined: &hints,
            library_rescan: Some(2),
            ..Default::default()
        },
        ..Default::default()
    };
    let selected = select_live_pipelined(&storage, &native, roots, None, None, None).unwrap();
    assert_eq!(selected.live, [true, true], "verified original GNU demand survives backend elimination");
}

#[test]
fn extern_replay_keeps_an_original_ir_definition_settled_after_codegen() {
    use bald_resolve_extract_types::LtoObjects;
    for retained_body in [false, true] {
        for settled in [false, true] {
            for codegen_span in [false, true] {
                let storage = LinkStorage::new();
                let definition = [LazySym::StrongDef(b"registration"), LazySym::StrongDef(b"secondary")];
                let generated = if retained_body { &definition[..] } else { &[][..] };
                let images = [
                    script_opening_fixture::image(generated),
                    script_opening_fixture::image(&definition),
                    script_opening_fixture::image(&[]),
                ];
                let units: Vec<_> = images
                    .iter()
                    .enumerate()
                    .map(|(index, data)| LtoUnit {
                        read_until: 0,
                        has_object_only: false,
                        name: if index == 1 { "libfallback.a(member)" } else { "generated.o" },
                        data,
                        syms: Some(if index == 0 {
                            generated
                        } else if index == 1 {
                            &definition
                        } else {
                            &[]
                        }),
                        meta: &[],
                        lazy: index == 1,
                        archive_name_len: if index == 1 { 13 } else { 0 },
                        archive_offset: None,
                        rank: 0,
                        grouped: false.into(),
                    })
                    .collect();
                let native = materialize_raw(&storage, units.iter().map(RawInput::Lto).collect(), false).unwrap();
                let mut completed = Default::default();
                let _ = LtoObjects { ir: Some(&completed), ..Default::default() };
                if settled {
                    completed.definitions.extend([(b"registration".to_vec(), 0), (b"secondary".to_vec(), 0)]);
                }
                let plan = Plan {
                    externs: ["registration", "secondary"]
                        .into_iter()
                        .map(|name| Read { guard: None, name: name.into(), position: 0, scan_position: 0 })
                        .collect(),
                    ..Default::default()
                };
                let roots = Roots {
                    expressions: Some(&plan),
                    lto: LtoObjects {
                        ir: Some(&completed),
                        start: if codegen_span { 0 } else { 2 },
                        count: 1,
                        ..Default::default()
                    },
                    ..Default::default()
                };
                let selected = select_live_pipelined(&storage, &native, roots, None, None, None).unwrap();
                assert_eq!(
                    selected.live,
                    [true, !settled && !retained_body, true],
                    "retained body={retained_body}, settled={settled}"
                );
            }
        }
    }
}

#[test]
fn only_opening_time_ready_provides_publish_a_settled_rescan_binding() {
    use bald_resolve_extract_types::expressions::Provide;
    let storage = LinkStorage::new();
    let symbols = [vec![LazySym::StrongUndef(b"xa")], vec![LazySym::StrongDef(b"t0")], vec![LazySym::StrongDef(b"xa")]];
    let images: Vec<_> = symbols.iter().map(|symbols| script_opening_fixture::image(symbols)).collect();
    let units: Vec<_> = symbols
        .iter()
        .zip(&images)
        .enumerate()
        .map(|(index, (symbols, data))| LtoUnit {
            read_until: 0,
            has_object_only: false,
            grouped: false.into(),
            name: "input",
            archive_name_len: 0,
            archive_offset: None,
            rank: 0,
            data,
            syms: Some(symbols),
            meta: &[],
            lazy: index == 2,
        })
        .collect();
    for at in [1, 2] {
        let native = materialize_raw(&storage, units.iter().map(RawInput::Lto).collect(), false).unwrap();
        let definitions = [(b"xa".to_vec(), at, true)];
        let plan = Plan {
            provides: vec![Provide {
                name: "xa".into(),
                position: at,
                unconditional: false,
                reads: vec![Read { name: "t0".into(), position: at, scan_position: at, guard: None }],
            }],
            ..Default::default()
        };
        let selection = select_live_pipelined(
            &storage,
            &native,
            Roots { definitions: &definitions, expressions: Some(&plan), ..Default::default() },
            None,
            None,
            None,
        )
        .unwrap();
        assert_eq!(selection.script_provided, Some(vec![(b"xa".to_vec(), at)]));
        assert_eq!(
            selection.script_definitions,
            if at == 2 { vec![b"xa".to_vec()] } else { Vec::new() },
            "a later RHS leaves an accepted PROVIDE unready; its archive must remain eligible during rescan"
        );
        assert_eq!(selection.live, [true, true, at == 1]);
    }
}
