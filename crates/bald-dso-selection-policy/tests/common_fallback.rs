use bald_dso_selection_policy::collect_nonpositional_common;
use bald_dynamic::SharedObject;
use bald_input_storage::{ArenaAlloc, LinkStorage};
use bald_input_types::DsoId;
use bald_layout_dyn_demand::DemandState;
use bald_resolve_types::{Definition, DynamicSource, NSHARDS, PositionalHistory, Resolution, Shard, intern_extra};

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
fn final_common_fallback_respects_visibility_and_the_original_lto_library_read() {
    let storage = LinkStorage::new();
    let mut resolution = resolution(&storage);
    let keys = storage.name_hash().keys();
    let id = intern_extra(&mut resolution.shards, &mut resolution.globals, keys, b"f3");
    resolution.globals[id.index()].def = Definition::Common { size: 8, align: 8 };
    let image = shared_image();
    let mut library = SharedObject::parse(&storage, "lib.so".into(), "lib.so", &image, true).unwrap();
    for checked in [false, true] {
        for visibility in [0, 1, 2, 3] {
            library.common_checked = checked;
            resolution.globals[id.index()].visibility = visibility;
            let mut state = DemandState::default();
            collect_nonpositional_common(std::slice::from_ref(&library), &resolution, &mut state);
            assert_eq!(
                state.unresolved.get(b"f3".as_slice()).is_some_and(|d| d.common),
                !checked && visibility == 0,
                "checked={checked}, visibility={visibility}"
            );
        }
    }
    let provider = DsoId::from_usize_unchecked(1);
    resolution.globals[id.index()].visibility = 0;
    resolution.globals[id.index()].def =
        Definition::Dynamic { source: DynamicSource::provider(provider), sym_type: 1, size: 8, weak: false };
    resolution.positional_history.push(PositionalHistory::CommonDefinition { global: id, copy_alignment: 0 });
    let mut state = DemandState::default();
    collect_nonpositional_common(&[], &resolution, &mut state);
    assert_eq!(state.common_providers.get(b"f3".as_slice()), Some(&provider));
}

// Minimal ELF64 shared definition table: f3 and f1 are ordinary functions.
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
