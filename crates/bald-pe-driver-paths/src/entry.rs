use bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL;

/// lld-link's findMangle() of an undefined entry, among the symbols defined
/// eagerly or by a library's index: on i386 the first stdcall, fastcall,
/// vectorcall or C++ function of its name, elsewhere the C++ one.
pub fn mangled_entry(
    entry: &str,
    i386: bool,
    cache: &bald_pe_extract_types::ExtractionCache<'_>,
) -> Option<String> {
    // Ordinary startup names are already in the extraction index. Avoid a
    // symbol-table allocation and scan when an archive defines the exact name.
    if cache
        .names
        .lookup(entry.as_bytes())
        .is_some_and(|id| cache.definers.get(id).is_some_and(Option::is_some))
    {
        return None;
    }
    let eager = cache.object_slots.iter().flat_map(|&slot| {
        let object = &cache.objects[&(slot, u64::MAX)];
        object
            .symbols
            .iter()
            .filter(|symbol| {
                symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL && symbol.section_number > 0
            })
            .map(|symbol| object.symbol_name(symbol))
    });
    if eager.clone().any(|name| name == entry.as_bytes()) {
        return None;
    }
    let indexed = cache
        .names
        .iter()
        .filter(|&(id, _)| cache.definers.get(id).is_some_and(Option::is_some))
        .map(|(_, name)| name);
    let names: Vec<_> = eager.chain(indexed).collect();
    bald_pe_write_types::find_mangle(entry, i386, false, names)
        .map(|name| String::from_utf8_lossy(name).into_owned())
}
