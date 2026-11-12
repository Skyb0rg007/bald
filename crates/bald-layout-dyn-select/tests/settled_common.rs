use bald_dso_selection_policy::order::InputOrder;
use bald_dynamic::SharedObject;
use bald_input_storage::{ArenaAlloc, LinkStorage};
use bald_input_types::DsoId;
use bald_layout_dyn_select::{ImportFlags, SelectionOptions, UnresolvedPolicy, selection::select_needed};
use bald_resolve_types::{
    Definition, DynamicSource, IR_COMMON_PROVIDER, NSHARDS, PositionalHistory, Resolution, Shard, StrongReference,
    intern_extra,
};

fn resolution<'a>(storage: &'a LinkStorage) -> Resolution<'a> {
    Resolution {
        lld_symbol_ranks: Vec::new(),
        lazy_definitions: Vec::new(),
        lazy_default_versions: Vec::new(),
        name_hash_keys: storage.name_hash().keys(),
        globals: Vec::new(),
        file_globals: Vec::new(),
        shards: (0..NSHARDS).map(|_| Shard::new_in(ArenaAlloc::new(storage))).collect(),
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
        rejected_symbols: Default::default(),
        active_script_provides: Default::default(),
        inherited_version_nodes: None,
        original_script_defs: Default::default(),
        discarded_dynamic_sizes: Default::default(),
        excluded_visibility: None,
        undefined_assigned: Vec::new(),
        script_sections: None,
        cross_ref_sections: None,
        gc_parents: None,
    }
}

#[test]
fn settled_ir_common_keeps_its_strong_provider_without_retaining_an_earlier_weak_dso() {
    let storage = LinkStorage::new();
    let mut resolution = resolution(&storage);
    let id = intern_extra(&mut resolution.shards, &mut resolution.globals, storage.name_hash().keys(), b"f3");
    let symbol = &mut resolution.globals[id.index()];
    symbol.def = Definition::Dynamic {
        source: DynamicSource::provider(DsoId::from_usize_unchecked(1)),
        sym_type: 1,
        size: 1,
        weak: false,
    };
    symbol.strong_ref = Some(StrongReference::Expression);
    resolution.positional_history.push(PositionalHistory::CommonDefinition { global: id, copy_alignment: 0 });
    let strong_image = shared_image();
    let mut weak_image = strong_image.clone();
    let symbols = 320 + b"\0f3\0f1\0".len();
    for index in [1, 2] {
        weak_image[symbols + index * 24 + 4] = 0x21;
    }
    let dsos = [
        SharedObject::parse(&storage, "weak.so".into(), "weak.so", &weak_image, true).unwrap(),
        SharedObject::parse(&storage, "strong.so".into(), "strong.so", &strong_image, false).unwrap(),
    ];
    for settled_ir in [false, true] {
        resolution.globals[id.index()].undef_type = if settled_ir { IR_COMMON_PROVIDER } else { 0 };
        let selected = select_needed(
            &[],
            &dsos,
            &resolution,
            SelectionOptions {
                script_facts: None,
                undefined_glob: &[],
                require_defined: &[],
                gc_sections: false,
                order: InputOrder { positional: true, file_positions: &[], dso_positions: &[1, 2] },
                unresolved: UnresolvedPolicy {
                    shared: true,
                    no_undefined: false,
                    unresolved: bald_args_elf::Unresolved::IgnoreAll,
                    undef_action: bald_args_elf::UndefAction::Fail,
                    allow_shlib_undefined: true,
                },
                lld: false,
            },
            &ImportFlags::default(),
            &[],
            &[id],
        )
        .unwrap();
        assert_eq!(selected.used_dsos.contains(&DsoId::from_usize_unchecked(0)), !settled_ir);
        assert!(selected.used_dsos.contains(&DsoId::from_usize_unchecked(1)));
    }
}

fn shared_image() -> Vec<u8> {
    let strings = b"\0f3\0f1\0";
    let symbols = 320 + strings.len();
    let text = symbols + 72;
    let mut image = vec![0; text + 2];
    image[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    image[16..18].copy_from_slice(&3u16.to_le_bytes());
    image[18..20].copy_from_slice(&62u16.to_le_bytes());
    image[20..24].copy_from_slice(&1u32.to_le_bytes());
    image[40..48].copy_from_slice(&64u64.to_le_bytes());
    image[52..54].copy_from_slice(&64u16.to_le_bytes());
    image[58..60].copy_from_slice(&64u16.to_le_bytes());
    image[60..62].copy_from_slice(&4u16.to_le_bytes());
    image[320..symbols].copy_from_slice(strings);
    for (section, kind, flags, offset, size, link, entry) in
        [(1, 3u32, 0u64, 320, strings.len(), 0u32, 0u64), (2, 11, 2, symbols, 72, 1, 24), (3, 1, 6, text, 2, 0, 0)]
    {
        let at = 64 + section * 64;
        image[at + 4..at + 8].copy_from_slice(&kind.to_le_bytes());
        image[at + 8..at + 16].copy_from_slice(&flags.to_le_bytes());
        image[at + 24..at + 32].copy_from_slice(&(offset as u64).to_le_bytes());
        image[at + 32..at + 40].copy_from_slice(&(size as u64).to_le_bytes());
        image[at + 40..at + 44].copy_from_slice(&link.to_le_bytes());
        image[at + 48..at + 56].copy_from_slice(&1u64.to_le_bytes());
        image[at + 56..at + 64].copy_from_slice(&entry.to_le_bytes());
    }
    for (symbol, name) in [(1, 1u32), (2, 4u32)] {
        let at = symbols + symbol * 24;
        image[at..at + 4].copy_from_slice(&name.to_le_bytes());
        image[at + 4] = 0x11;
        image[at + 6..at + 8].copy_from_slice(&3u16.to_le_bytes());
        image[at + 16..at + 24].copy_from_slice(&1u64.to_le_bytes());
    }
    image[text..].copy_from_slice(&[0xc3, 0xc3]);
    image
}
