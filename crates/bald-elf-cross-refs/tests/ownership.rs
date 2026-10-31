use bald_address_domains::FileOffset;
use bald_address_domains::Lma;
use bald_elf_cross_refs::{BoundPolicy, OwnerInputs, TargetSection, record, target_section};
use bald_input_name::{NameHashContext, NameHashKeys};
use bald_input_types::GlobalId;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_resolve_types::{Definition, Resolution};
use bald_resolve_types::{Global, NSHARDS, RejectedSymbols, Shard, intern_extra};
use bald_script_env::SectionRef;
use bald_script_expr::eval::SymbolSection;
use rustc_hash::FxHashMap;

fn resolution<'a>(keys: &'a NameHashKeys, globals: Vec<Global<'a>>) -> Resolution<'a> {
    Resolution {
        lld_symbol_ranks: Vec::new(),
        name_hash_keys: keys,
        globals,
        file_globals: Vec::new(),
        shards: Vec::new(),
        start_stop_defined: Vec::new(),
        start_stop_renamed: Vec::new(),
        linker_aliases: Vec::new(),
        defsym_aliases: Vec::new(),
        has_common: false,
        undefined: Vec::new(),
        undefined_tail: 0,
        positional_history: Vec::new(),
        strong_dynamic_references: Vec::new(),
        absolute_assigned: Vec::new(),
        fixed_assigned: Vec::new(),
        moving_absolute_assigned: Vec::new(),
        script_symbols: Vec::new(),
        dso_name_globals: Vec::new(),
        rejected_symbols: RejectedSymbols::default(),
        active_script_provides: Default::default(),
        inherited_version_nodes: None,
        original_script_defs: FxHashMap::default(),
        undefined_assigned: Vec::new(),
        script_sections: None,
        cross_ref_sections: None,
        lazy_definitions: Vec::new(),
    }
}

fn section(
    name: &[u8],
    flags: u64,
    sh_type: u32,
    size: u64,
    align: u64,
    addr: u64,
) -> OutputSection {
    OutputSection {
        mbind_node: 0,
        name: name.into(),
        flags,
        sh_type,
        size,
        align,
        addr,
        lma: Lma::at_vma(addr),
        offset: FileOffset::new(0),
        inputs: bald_output_section_bits::HostedInputs::ORDINARY,
        script_command: None,
        entsize: 0,
        rank: 0,
        script_name_primary: true,
        backend_metadata: bald_output_section_bits::BackendMetadata::NONE,
        script_input_policy: bald_output_section_bits::ScriptInputPolicy::NONE,
    }
}

#[test]
fn script_ownership_is_typed_not_inferred_from_numeric_ranges() {
    let context = NameHashContext::default();
    let keys = context.keys();
    let mut resolution = resolution(keys, Vec::new());
    let storage = bald_input_storage::LinkStorage::new();
    resolution.shards = (0..NSHARDS)
        .map(|_| Shard::new_in(bald_input_storage::ArenaAlloc::new(&storage)))
        .collect();
    let names: [&[u8]; 4] = [b"relative", b"absolute", b"dot", b"__start_foo"];
    let ids: Vec<_> = names
        .iter()
        .map(|&name| {
            let id = intern_extra(&mut resolution.shards, &mut resolution.globals, keys, name);
            resolution.globals[id.index()].def = Definition::LinkerDefined;
            id
        })
        .collect();
    let outsecs = vec![
        section(b".text", 2, 1, 32, 8, 0x400000),
        section(b"foo", 2, 1, 32, 8, 0x500000),
    ];
    // The relative value is outside its owner; the absolute value is inside
    // it. Both references must retain their evaluated kind rather than use
    // an address-range guess. LLD intentionally ignores dot ownership here.
    let values = [
        (b"relative".to_vec(), 0xdeadbeef),
        (b"absolute".to_vec(), 0x500000),
        (b"dot".to_vec(), 0x500008),
        (b"__start_foo".to_vec(), 0x500000),
    ]
    .into_iter()
    .collect();
    let sections = [
        (
            b"relative".to_vec(),
            SymbolSection::Section(SectionRef::Name("foo".into())),
        ),
        (b"absolute".to_vec(), SymbolSection::Absolute),
        (
            b"dot".to_vec(),
            SymbolSection::Section(SectionRef::Output(1)),
        ),
        (b"__start_foo".to_vec(), SymbolSection::Absolute),
    ]
    .into_iter()
    .collect();
    let script = bald_script_parse::parse_linking_for(
        "SECTIONS { foo : { dot = .; BYTE(1); } }",
        None,
        false,
        true,
    )
    .unwrap()
    .sections
    .unwrap();
    for lld in [false, true] {
        record(
            &mut resolution,
            OwnerInputs {
                files: &[],
                placements: &[],
                script: Some(&script),
                page: 0x1000,
                header_size: 64,
                symbols: Some(bald_layout_script_state::ScriptSymbols {
                    values: &values,
                    sections: &sections,
                }),
                sections: &outsecs,
                commons: &[],
                common: None,
                tls_common: None,
                lld,
                dynamic: None,
            },
        )
        .unwrap();
        assert_eq!(
            target_section(
                &[],
                &resolution,
                &[],
                &outsecs,
                0,
                BoundPolicy::Final,
                ids[0]
            ),
            Some(TargetSection::Output(OutputSectionId::from_u32(1)))
        );
        assert_eq!(
            target_section(
                &[],
                &resolution,
                &[],
                &outsecs,
                0,
                BoundPolicy::Final,
                ids[1]
            ),
            None
        );
        assert_eq!(
            target_section(
                &[],
                &resolution,
                &[],
                &outsecs,
                0,
                BoundPolicy::Final,
                ids[2]
            ),
            (!lld).then_some(TargetSection::Output(OutputSectionId::from_u32(1)))
        );
        // Explicit ABSOLUTE also overrides a same-spelled synthetic bound.
        assert_eq!(
            target_section(
                &[],
                &resolution,
                &[],
                &outsecs,
                0,
                BoundPolicy::Final,
                ids[3]
            ),
            None
        );
    }
}

#[test]
fn allocated_common_and_linker_bounds_have_explicit_owners() {
    let context = NameHashContext::default();
    let keys = context.keys();
    let mut resolution = resolution(
        keys,
        vec![
            Global::undefined(b"common"),
            Global::undefined(b"__stop_foo"),
        ],
    );
    resolution.globals[0].def = Definition::Common { size: 8, align: 8 };
    resolution.globals[1].def = Definition::LinkerDefined;
    let outsecs = vec![section(b"foo", 2, 8, 16, 8, 0x500000)];
    record(
        &mut resolution,
        OwnerInputs {
            files: &[],
            placements: &[],
            script: None,
            page: 0x1000,
            header_size: 64,
            symbols: None,
            sections: &outsecs,
            commons: &[(GlobalId::from_u32(0), 0)],
            common: Some(OutputSectionId::from_u32(0)),
            tls_common: None,
            lld: true,
            dynamic: None,
        },
    )
    .unwrap();
    assert_eq!(
        target_section(
            &[],
            &resolution,
            &[],
            &outsecs,
            0,
            BoundPolicy::Deferred,
            GlobalId::from_u32(0)
        ),
        Some(TargetSection::Output(OutputSectionId::from_u32(0)))
    );
    assert_eq!(
        target_section(
            &[],
            &resolution,
            &[],
            &outsecs,
            0,
            BoundPolicy::Deferred,
            GlobalId::from_u32(1)
        ),
        None
    );
    for id in [0, 1] {
        assert_eq!(
            target_section(
                &[],
                &resolution,
                &[],
                &outsecs,
                0,
                BoundPolicy::Final,
                GlobalId::from_u32(id)
            ),
            Some(TargetSection::Output(OutputSectionId::from_u32(0)))
        );
    }
}

#[test]
fn lld_early_conditional_aliases_and_reassignments_preserve_typed_owners() {
    let context = NameHashContext::default();
    let keys = context.keys();
    let storage = bald_input_storage::LinkStorage::new();
    let mut resolution = resolution(keys, Vec::new());
    resolution.shards = (0..NSHARDS)
        .map(|_| Shard::new_in(bald_input_storage::ArenaAlloc::new(&storage)))
        .collect();
    let names: [&[u8]; 10] = [
        b"dot",
        b"plus",
        b"alias",
        b"direct",
        b"choose_dot",
        b"choose_section",
        b"forward",
        b"later",
        b"earlier",
        b"sentinel",
    ];
    let ids: Vec<_> = names
        .iter()
        .map(|&name| {
            let id = intern_extra(&mut resolution.shards, &mut resolution.globals, keys, name);
            resolution.globals[id.index()].def = Definition::LinkerDefined;
            id
        })
        .collect();
    let script = bald_script_parse::parse_linking_for(
        "SECTIONS { foo : { dot = .; plus = . + 0; alias = plus; direct = ADDR(foo); choose_dot = . ? direct : dot; choose_section = . == 0 ? direct : ABSOLUTE(direct); forward = later; later = ADDR(foo); earlier = later; later = .; sentinel = (ABSOLUTE(.) - 1) == 0 ? direct : ABSOLUTE(direct); BYTE(1); } }",
        None, false, true,
    ).unwrap().sections.unwrap();
    let values = names
        .iter()
        .map(|&name| (name.to_vec(), 0xdeadbeef))
        .collect();
    // Final evaluation gives all these test inputs real sections. Early
    // diagnostic ownership must derive independently from the AST/order.
    let sections = names
        .iter()
        .map(|&name| (name.to_vec(), SymbolSection::Section(SectionRef::Output(0))))
        .collect();
    let outputs = [section(b"foo", 2, 1, 16, 8, 0x500000)];
    record(
        &mut resolution,
        OwnerInputs {
            files: &[],
            placements: &[],
            script: Some(&script),
            page: 0x1000,
            header_size: 64,
            symbols: Some(bald_layout_script_state::ScriptSymbols {
                values: &values,
                sections: &sections,
            }),
            sections: &outputs,
            commons: &[],
            common: None,
            tls_common: None,
            lld: true,
            dynamic: None,
        },
    )
    .unwrap();
    for (index, id) in ids.into_iter().enumerate() {
        let expected = matches!(index, 3 | 5 | 8 | 9)
            .then_some(TargetSection::Output(OutputSectionId::from_u32(0)));
        assert_eq!(
            target_section(&[], &resolution, &[], &outputs, 0, BoundPolicy::Final, id),
            expected,
            "{}",
            String::from_utf8_lossy(names[index])
        );
    }
}

#[test]
fn unallocated_common_uses_logical_owner_without_changing_symbol_values() {
    for physical in [false, true] {
        for absolute in [false, true] {
            let context = NameHashContext::default();
            let keys = context.keys();
            let storage = bald_input_storage::LinkStorage::new();
            let mut resolution = resolution(keys, Vec::new());
            resolution.shards = (0..NSHARDS)
                .map(|_| Shard::new_in(bald_input_storage::ArenaAlloc::new(&storage)))
                .collect();
            let obj = intern_extra(
                &mut resolution.shards,
                &mut resolution.globals,
                keys,
                b"obj",
            );
            resolution.globals[obj.index()].def = Definition::Common { size: 8, align: 8 };
            resolution.has_common = true;
            let alias = intern_extra(
                &mut resolution.shards,
                &mut resolution.globals,
                keys,
                b"target",
            );
            resolution.globals[alias.index()].def = Definition::LinkerDefined;
            let expression = if absolute { "ABSOLUTE(obj)" } else { "obj" };
            let script = bald_script_parse::parse_linking_for(
                &format!("SECTIONS {{ .to : {{ target = {expression}; *(COMMON) }} }}"),
                None,
                false,
                true,
            )
            .unwrap()
            .sections
            .unwrap();
            let mut outputs = vec![section(b".from", 3, 1, 8, 8, 0x400000)];
            if physical {
                outputs.push(section(b".to", 3, 1, 0, 8, 0x800000));
            }
            let values = [(b"target".to_vec(), 0)].into_iter().collect();
            let sections = [(b"target".to_vec(), SymbolSection::Absolute)]
                .into_iter()
                .collect();
            record(
                &mut resolution,
                OwnerInputs {
                    files: &[],
                    placements: &[],
                    script: Some(&script),
                    page: 0x1000,
                    header_size: 0,
                    symbols: Some(bald_layout_script_state::ScriptSymbols {
                        values: &values,
                        sections: &sections,
                    }),
                    sections: &outputs,
                    commons: &[],
                    common: None,
                    tls_common: None,
                    lld: true,
                    dynamic: None,
                },
            )
            .unwrap();
            let expected = if physical {
                TargetSection::Output(OutputSectionId::from_u32(1))
            } else {
                TargetSection::Named(b".to")
            };
            assert_eq!(
                target_section(
                    &[],
                    &resolution,
                    &[],
                    &outputs,
                    0,
                    BoundPolicy::Deferred,
                    obj
                ),
                Some(expected)
            );
            let actual = target_section(
                &[],
                &resolution,
                &[],
                &outputs,
                0,
                BoundPolicy::Deferred,
                alias,
            );
            if absolute {
                assert_eq!(actual, None);
            } else {
                assert_eq!(
                    actual,
                    if physical {
                        Some(TargetSection::Output(OutputSectionId::from_u32(1)))
                    } else {
                        Some(TargetSection::Named(b".to"))
                    }
                );
            }
            assert_eq!(values[b"target".as_slice()], 0);
        }
    }
}

#[test]
fn named_and_indexed_owners_keep_distinct_raw_identities() {
    let context = NameHashContext::default();
    let keys = context.keys();
    let mut resolution = resolution(keys, Vec::new());
    let storage = bald_input_storage::LinkStorage::new();
    resolution.shards = (0..NSHARDS)
        .map(|_| Shard::new_in(bald_input_storage::ArenaAlloc::new(&storage)))
        .collect();
    let names: [&[u8]; 4] = [b"indexed", b"named", b"unmaterialized", b"absolute"];
    let ids: Vec<_> = names
        .iter()
        .map(|&name| {
            let id = intern_extra(&mut resolution.shards, &mut resolution.globals, keys, name);
            resolution.globals[id.index()].def = Definition::LinkerDefined;
            id
        })
        .collect();
    let outputs = vec![
        section(b"raw\xff", 2, 1, 8, 1, 0x400000),
        section(b"raw\xef\xbf\xbd", 2, 1, 8, 1, 0x400000),
        section(b"raw\xff", 2, 1, 8, 1, 0x500000),
    ];
    let sections = [
        (
            b"indexed".to_vec(),
            SymbolSection::Section(SectionRef::Output(0)),
        ),
        (
            b"named".to_vec(),
            SymbolSection::Section(SectionRef::Name(b"raw\xff".as_slice().into())),
        ),
        (
            b"unmaterialized".to_vec(),
            SymbolSection::Section(SectionRef::Name(b"empty\xff".as_slice().into())),
        ),
        (b"absolute".to_vec(), SymbolSection::Absolute),
    ]
    .into_iter()
    .collect();
    let values = names
        .into_iter()
        .map(|name| (name.to_vec(), 0x400000))
        .collect();
    for lld in [false, true] {
        record(
            &mut resolution,
            OwnerInputs {
                files: &[],
                placements: &[],
                script: None,
                page: 0x1000,
                header_size: 0,
                symbols: Some(bald_layout_script_state::ScriptSymbols {
                    values: &values,
                    sections: &sections,
                }),
                sections: &outputs,
                commons: &[],
                common: None,
                tls_common: None,
                lld,
                dynamic: None,
            },
        )
        .unwrap();
        let owners: Vec<_> = ids
            .iter()
            .map(|&id| target_section(&[], &resolution, &[], &outputs, 0, BoundPolicy::Final, id))
            .collect();
        // An explicit index remains exact. Name lookup preserves the previous
        // last matching output, with raw bytes distinct from Unicode repair.
        assert_eq!(
            owners,
            vec![
                Some(TargetSection::Output(OutputSectionId::from_u32(0))),
                Some(TargetSection::Output(OutputSectionId::from_u32(2))),
                Some(TargetSection::Named(b"empty\xff")),
                None,
            ]
        );
    }
}
