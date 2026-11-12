//! Older GNU dlltool puts delay address slots in ordinary .idata$ pieces.
use bald_coff::CoffObject;
use rustc_hash::FxHashSet;

pub(super) fn members(objects: &[CoffObject<'_>]) -> Vec<bool> {
    let import_member = |object: &CoffObject<'_>| {
        object.sections.iter().enumerate().any(|(si, _)| object.section_name_at(si) == b".idata$5")
    };
    let groups: FxHashSet<_> = objects
        .iter()
        .filter(|object| import_member(object))
        .flat_map(|object| {
            object.symbols.iter().filter_map(|symbol| {
                (symbol.section_number > 0)
                    .then(|| object.symbol_name(symbol).strip_prefix(b"__DELAY_IMPORT_DESCRIPTOR_"))
                    .flatten()
            })
        })
        .collect();
    if groups.is_empty() {
        return Vec::new();
    }
    objects
        .iter()
        .map(|object| {
            import_member(object)
                && object.symbols.iter().any(|symbol| {
                    let name = object.symbol_name(symbol);
                    name.strip_prefix(b"__DELAY_IMPORT_DESCRIPTOR_")
                        .or_else(|| name.strip_prefix(b"__tailMerge_"))
                        .or_else(|| name.strip_prefix(b"__").and_then(|name| name.strip_suffix(b"_iname")))
                        .is_some_and(|group| groups.contains(group))
                })
        })
        .collect()
}
