/// A cached name or a reference introduced by an earlier patch may bind.
pub(crate) fn may_reference(
    shelf: &bald_elf_replace_inputs::Shelf<'_, '_, '_>,
    names: &rustc_hash::FxHashSet<Vec<u8>>,
) -> bool {
    shelf.state.is_some_and(|state| {
        state.objects.iter().any(|object| object.undefined.iter().any(|name| names.contains(name)))
    }) || shelf.may_use(names)
}

/// `previously_named` (`bald_elf_replace_complete`) for any of `keys`: the objects' names gathered once.
pub(crate) fn named_before<'k>(
    shelf: &'k bald_elf_replace_inputs::Shelf<'_, '_, '_>,
    keys: impl Iterator<Item = &'k str>,
) -> impl Fn(&[u8]) -> bool + 'k {
    let (mut stated, mut cached) =
        (rustc_hash::FxHashSet::default(), rustc_hash::FxHashMap::<(u32, u64), Vec<u64>>::default());
    for key in keys {
        if let Some(record) = shelf.state.and_then(|s| s.objects.iter().find(|o| o.key == key)) {
            stated.extend(
                record
                    .undefined
                    .iter()
                    .chain(record.names.iter().map(|n| &n.name))
                    .chain(&record.spare)
                    .map(Vec::as_slice),
            );
        } else if let Some(entry) = bald_elf_replace_old::recorded(shelf.loaded, key) {
            entry.meta.iter().for_each(|meta| cached.entry((meta.len, meta.h)).or_default().push(meta.c));
        }
    }
    move |name: &[u8]| {
        // (The second hash only of a name the first one finds.)
        let hashed = || {
            let first = u32::try_from(name.len()).ok().map(|len| (len, bald_input_name::name_bytes_hash(name)));
            let found = first.and_then(|first| cached.get(&first));
            found.is_some_and(|confirms| confirms.contains(&bald_input_name::name_confirm(shelf.keys, name)))
        };
        stated.contains(name) || (!cached.is_empty() && hashed())
    }
}
