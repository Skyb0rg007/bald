use bald_input_storage::{ArenaAlloc, LinkStorage};
use bald_resolve_defsym::{DefsymAliases, resolve_defsym_aliases};
use bald_resolve_types::{Definition, NSHARDS, Shard};

#[test]
fn gnu_seeds_an_alias_cycle_only_when_it_precedes_its_external_user() {
    for (pairs, seeded) in
        [([("user", "a"), ("a", "b"), ("b", "a")], false), ([("a", "b"), ("b", "a"), ("user", "a")], true)]
    {
        let storage = LinkStorage::new();
        let mut shards = bald_resolve_types::NameIndex::new((0..NSHARDS).map(|_| Shard::new_in(ArenaAlloc::new(&storage))).collect(), None);
        let aliases: Vec<_> = pairs.into_iter().map(|(a, b)| (a.to_owned(), b.to_owned())).collect();
        let mut errors = Vec::new();
        let mut globals = Vec::new();
        resolve_defsym_aliases(
            &storage,
            storage.name_hash().keys(),
            DefsymAliases { aliases: &aliases, relocatable: false, allocate_common: false, inherit_visibility: true },
            &mut shards,
            &mut globals,
            &mut Vec::new(),
            &mut errors,
        );
        assert_eq!(errors.is_empty(), seeded);
        assert_eq!(globals.iter().all(|g| matches!(g.def, Definition::Absolute { value: 0, .. })), seeded);
    }
}
