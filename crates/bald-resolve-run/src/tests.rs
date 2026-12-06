use super::*;
use bald_input_storage::ArenaAlloc;
use bald_resolve_shard_state::ShardOut;
use bald_resolve_types::{
    NSHARDS, PositionalHistory, RANK_COMMON, Shard, ShardEntry, name_confirm, name_hash, shard_of_hash,
};

fn merged_snapshot(workers: usize) -> Vec<String> {
    rayon::ThreadPoolBuilder::new().num_threads(workers).build().unwrap().install(|| {
        let storage = LinkStorage::new();
        let keys = storage.name_hash().keys();
        let names: Vec<_> = (0..64).map(|i| format!("merge_symbol_{i}")).collect();
        // Shards write their globals in final places: shard-major order.
        let mut order: Vec<usize> = (0..names.len()).collect();
        order.sort_by_key(|&i| shard_of_hash(name_hash(names[i].as_bytes())));
        let mut ids = vec![GlobalId::from_u32(0); names.len()];
        let mut globals = Vec::new();
        for &ordinal in &order {
            ids[ordinal] = GlobalId::from_usize_unchecked(globals.len());
            let mut global = Global::undefined(names[ordinal].as_bytes());
            if ordinal % 2 != 0 {
                global.rank = RANK_COMMON;
                global.def = Definition::Common { size: ordinal as u64, align: 8 };
            }
            globals.push(global);
        }
        let mut symbols = ids.clone();
        let mut reversed: Vec<_> = ids.iter().copied().rev().collect();
        let mut empty = Vec::new();
        let file_globals = vec![symbols.as_mut_slice(), reversed.as_mut_slice(), &mut empty];
        let shard_out = (0..NSHARDS)
            .map(|shard| {
                let mine: Vec<GlobalId> = (0..globals.len())
                    .map(GlobalId::from_usize_unchecked)
                    .filter(|id| shard_of_hash(name_hash(globals[id.index()].name())) == shard)
                    .collect();
                let mut map = Shard::with_capacity_in(mine.len(), ArenaAlloc::new(&storage));
                for id in &mine {
                    let name = globals[id.index()].name();
                    let hash = name_confirm(keys, name);
                    map.insert_unique(hash, ShardEntry::new(hash, name.len() as u32, id.index() as u32), |entry| {
                        entry.table_hash()
                    });
                }
                ShardOut {
                    map,
                    undefined: mine.iter().copied().filter(|id| globals[id.index()].rank == RANK_UNDEF).collect(),
                    tls_candidates: mine.clone(),
                    positional_history: (mine.iter())
                        .map(|&global| PositionalHistory::Demand {
                            global,
                            file: FileId::from_usize_unchecked(shard % 3),
                        })
                        .collect(),
                    errors: vec![ResolveError::other(format!("shard-{shard}"))],
                    saw_common: shard == 0,
                    marker: std::marker::PhantomData,
                }
            })
            .collect();
        let merged = merge_mid(
            ResolveMid {
                name_hash_keys: keys,
                globals,
                shard_out,
                file_globals,
                errors: vec![ResolveError::other("initial".to_string())],
                keyed: None,
            },
            8,
        )
        .unwrap();
        assert_eq!(merged.globals.len(), names.len());
        assert!(merged.globals.capacity() >= names.len() + 8);
        assert!(merged.has_common);
        assert!(merged.file_globals[2].is_empty());
        for (index, name) in names.iter().enumerate() {
            let global = merged.file_globals[0][index];
            assert_eq!(merged.globals[global.index()].name(), name.as_bytes());
            assert_eq!(lookup_gidx(&merged.shards, keys, name.as_bytes()), Some(global));
            assert_eq!(merged.file_globals[1][names.len() - 1 - index], global);
        }
        assert_eq!(merged.undefined.len(), 32);
        assert!(merged.undefined.iter().all(|global| merged.globals[global.index()].rank == RANK_UNDEF));
        assert_eq!(merged.tls_candidates.len(), names.len());
        let mut snapshot: Vec<String> = merged.errors.into_iter().map(|error| error.message).collect();
        for (shard, map) in merged.shards.maps.iter().enumerate() {
            let mut indices: Vec<_> = map.iter().map(|entry| entry.global_index()).collect();
            indices.sort_unstable();
            snapshot.push(format!("shard {shard}: {indices:?}"));
        }
        snapshot.extend(
            merged.globals.iter().map(|global| format!("{:?} {} {:?}", global.name(), global.rank, global.def)),
        );
        snapshot.push(format!("{:?}", merged.undefined));
        snapshot.push(format!("{:?}", merged.tls_candidates));
        snapshot.push(format!("{:?}", merged.positional_history));
        snapshot
    })
}

#[test]
fn serial_and_parallel_merge_preserve_global_order_maps_and_ids() {
    assert_eq!(merged_snapshot(1), merged_snapshot(4));
}

#[test]
fn shared_real_alias_mentions_cannot_inherit_literal_option_force() {
    let storage = LinkStorage::new();
    let keys = storage.name_hash().keys();
    let mut shards = bald_resolve_types::NameIndex::new(
        (0..NSHARDS).map(|_| Shard::new_in(ArenaAlloc::new(&storage))).collect(),
        None,
    );
    let mut globals = Vec::new();
    let foo = bald_resolve_types::intern_extra(&mut shards, &mut globals, keys, b"foo");
    globals[foo.index()].set_strong_ref(Some(bald_resolve_types::StrongReference::Forced));
    bald_resolve_wrap_metadata::transfer(
        &[],
        [(b"__real_foo".as_slice(), false)].into_iter(),
        &["foo".into()],
        [b"__real_foo".as_slice()].into_iter(),
        &shards,
        keys,
        &mut globals,
    );
    assert!(globals[foo.index()].strong_ref().is_none());
}
