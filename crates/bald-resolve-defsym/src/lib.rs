//! `--defsym alias=target`: binding an alias to what its target resolved to.

use bald_input_name::NameHashKeys;
use bald_input_storage::LinkStorage;
use bald_input_types::GlobalId;
use bald_resolve_types::{
    Definition, Global, RANK_STRONG, RANK_UNDEF, Shard, intern_extra, lookup_gidx,
    start_stop_target,
};

/// Resolve --defsym alias chains to a fixed point after all direct values are
/// installed. Unresolved and cyclic chains become stable diagnostics.
pub fn resolve_defsym_aliases<'link>(
    storage: &'link LinkStorage,
    name_hash_keys: &NameHashKeys,
    aliases: &[(String, String)],
    shards: &mut [Shard],
    globals: &mut Vec<Global<'link>>,
    start_stop_defined: &mut Vec<GlobalId>,
    errors: &mut Vec<String>,
) -> Vec<(&'link [u8], &'link [u8])> {
    let mut linker_aliases = Vec::new();
    storage.with_arena(|arena| {
        let mut pending: Vec<usize> = (0..aliases.len()).collect();
        while !pending.is_empty() {
            let previous_len = pending.len();
            let mut unresolved = Vec::new();
            for index in pending {
                let (alias, target) = &aliases[index];
                let found = lookup_gidx(shards, name_hash_keys, target.as_bytes()).map(|target| {
                    let global = &globals[target.index()];
                    (global.def, global.value, global.rank)
                });
                let Some((definition, value, rank)) = found else {
                    unresolved.push(index);
                    continue;
                };
                let made = matches!(definition, Definition::LinkerDefined);
                if rank == RANK_UNDEF && !made {
                    unresolved.push(index);
                    continue;
                }
                let name = arena.aligned_copy(alias.as_bytes());
                let index = intern_extra(shards, globals, name_hash_keys, name);
                if made {
                    linker_aliases.push((name, arena.aligned_copy(target.as_bytes())));
                }
                let global = &mut globals[index.index()];
                global.def = definition;
                global.value = value;
                global.rank = RANK_STRONG;
                if matches!(definition, Definition::LinkerDefined)
                    && start_stop_target(name).is_some()
                {
                    start_stop_defined.push(index);
                }
            }
            if unresolved.len() == previous_len {
                for index in unresolved {
                    let (alias, target) = &aliases[index];
                    errors.push(format!(
                        "--defsym {alias}={target}: target symbol `{target}` is undefined or cyclic"
                    ));
                }
                break;
            }
            pending = unresolved;
        }
    });
    linker_aliases
}
