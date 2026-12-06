use bald_dso_selection_policy::collect_nonpositional_common;
use bald_dynamic::SharedObject;
use bald_input_storage::{ArenaAlloc, LinkStorage};
use bald_input_types::DsoId;
use bald_layout_dyn_demand::DemandState;
use bald_resolve_types::{Definition, DynamicSource, NSHARDS, PositionalHistory, Resolution, Shard, intern_extra};
use bald_test_support_elf_images::shared_image;
use bald_test_support_resolution::empty_resolution;

fn resolution<'a>(storage: &'a LinkStorage) -> Resolution<'a> {
    Resolution {
        shards: bald_resolve_types::NameIndex::new((0..NSHARDS).map(|_| Shard::new_in(ArenaAlloc::new(storage))).collect(), None),
        ..empty_resolution(storage.name_hash().keys(), Vec::new())
    }
}

#[test]
fn final_common_fallback_respects_visibility_and_the_original_lto_library_read() {
    let storage = LinkStorage::new();
    let mut resolution = resolution(&storage);
    let keys = storage.name_hash().keys();
    let id = intern_extra(&mut resolution.shards, &mut resolution.globals, keys, b"f3");
    resolution.globals[id.index()].def = Definition::Common { size: 8, align: 8 };
    let image = shared_image(0x11);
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
