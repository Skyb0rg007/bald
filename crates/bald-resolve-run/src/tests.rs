use super::*;
use bald_input_storage::ArenaAlloc;
use bald_resolve_shard_state::{ShardGlobalId, UnrebasedPositionalHistory};
use bald_resolve_types::{RANK_COMMON, Shard, ShardEntry, name_confirm, name_hash, shard_of_hash};

fn merged_snapshot(workers: usize) -> Vec<String> {
    rayon::ThreadPoolBuilder::new().num_threads(workers).build().unwrap().install(|| {
        let storage = LinkStorage::new();
        let keys = storage.name_hash().keys();
        let names: Vec<_> = (0..64).map(|i| format!("merge_symbol_{i}")).collect();
        let mut groups: [Vec<Global<'_>>; NSHARDS] = std::array::from_fn(|_| Vec::new());
        let mut symbols = Vec::new();
        for (ordinal, name) in names.iter().enumerate() {
            let shard = shard_of_hash(name_hash(name.as_bytes()));
            let index = ShardGlobalId::from_usize_unchecked(groups[shard].len());
            symbols.push(ShardedGlobalId::new(shard, index));
            let mut global = Global::undefined(name.as_bytes());
            if ordinal % 2 != 0 {
                global.rank = RANK_COMMON;
                global.def = Definition::Common { size: ordinal as u64, align: 8 };
            }
            groups[shard].push(global);
        }
        let mut reversed: Vec<_> = symbols.iter().copied().rev().collect();
        let mut empty = Vec::new();
        let file_globals = vec![symbols.as_mut_slice(), reversed.as_mut_slice(), &mut empty];
        let shard_out = groups
            .into_iter()
            .enumerate()
            .map(|(shard, globals)| {
                let mut map = Shard::with_capacity_in(globals.len(), ArenaAlloc::new(&storage));
                for (local, global) in globals.iter().enumerate() {
                    let hash = name_confirm(keys, global.name());
                    map.insert_unique(hash, ShardEntry::new(hash, global.name().len() as u32, local as u32), |entry| {
                        entry.table_hash()
                    });
                }
                ShardOut {
                    map,
                    undefined: globals
                        .iter()
                        .enumerate()
                        .filter(|(_, global)| global.rank == RANK_UNDEF)
                        .map(|(index, _)| index as u32)
                        .collect(),
                    tls_candidates: (0..globals.len()).map(|index| index as u32).collect(),
                    positional_history: (0..globals.len())
                        .map(|index| UnrebasedPositionalHistory::Demand {
                            global: ShardGlobalId::from_usize_unchecked(index),
                            file: FileId::from_usize_unchecked(shard % 3),
                        })
                        .collect(),
                    globals,
                    errors: vec![ResolveError::other(format!("shard-{shard}"))],
                    saw_common: shard == 0,
                }
            })
            .collect();
        let merged = merge_mid(
            ResolveMid {
                name_hash_keys: keys,
                shard_out,
                file_globals,
                errors: vec![ResolveError::other("initial".to_string())],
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
        for (shard, map) in merged.shards.iter().enumerate() {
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
fn serial_and_parallel_merge_preserve_global_order_maps_and_rebased_ids() {
    assert_eq!(merged_snapshot(1), merged_snapshot(4));
}

#[test]
fn shared_real_alias_mentions_cannot_inherit_literal_option_force() {
    let storage = LinkStorage::new();
    let keys = storage.name_hash().keys();
    let mut shards: Vec<_> = (0..NSHARDS).map(|_| Shard::new_in(ArenaAlloc::new(&storage))).collect();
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
