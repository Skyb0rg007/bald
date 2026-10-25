//! `/ORDER:@file`: lay COMDAT functions out in the order a file lists them.
use super::{CoffObject, Contribution, FxHashMap, FxHashSet, InputSectionRef};
use bald_coff_types::{IMAGE_SCN_LNK_COMDAT, IMAGE_SYM_CLASS_STATIC};

/// Each COMDAT section's leader: the symbol after its section definition
/// that names the section, which lld-link and link.exe order by.
pub fn comdat_leaders<'a>(object: &'a CoffObject<'a>) -> Vec<(usize, &'a [u8])> {
    let mut leaders = Vec::new();
    let mut seen = FxHashSet::default();
    for (index, symbol) in object.symbols.iter().enumerate() {
        let Some(section) = usize::try_from(symbol.section_number)
            .ok()
            .and_then(|number| number.checked_sub(1))
        else {
            continue;
        };
        let Some(header) = object.sections.get(section) else {
            continue;
        };
        let definition = symbol.storage_class == IMAGE_SYM_CLASS_STATIC && symbol.aux_count > 0;
        if header.characteristics & IMAGE_SCN_LNK_COMDAT == 0
            || definition
            || symbol.name_len == 0
            || !seen.insert(section)
        {
            continue;
        }
        let id = bald_coff_types::SymbolId::from_u32(index as u32);
        leaders.push((section, object.symbol_name_at(id)));
    }
    leaders
}

/// `/ORDER` names that lead no COMDAT section, which lld-link warns about.
pub fn missing_order_symbols<'a>(
    objects: &[CoffObject<'_>],
    order: &'a [bstr::BString],
    i386: bool,
    mingw: bool,
) -> Vec<&'a bstr::BString> {
    if order.is_empty() {
        return Vec::new();
    }
    let leaders: rustc_hash::FxHashSet<&[u8]> = objects
        .iter()
        .flat_map(comdat_leaders)
        .map(|(_, name)| name)
        .collect();
    order
        .iter()
        .filter(|name| {
            if i386 && !bald_pe_write_types::lld_decorated(name.as_slice(), mingw) {
                !leaders.contains([b"_".as_slice(), name.as_slice()].concat().as_slice())
            } else {
                !leaders.contains(name.as_slice())
            }
        })
        .collect()
}

/// Within each run of one output section and one input section name, put
/// the listed leaders first, in list order; the rest keep their order.
pub(super) fn apply(
    objects: &[CoffObject<'_>],
    contributions: &mut [Contribution],
    order: &[bstr::BString],
) {
    let mut priority: FxHashMap<&[u8], usize> = FxHashMap::default();
    for (index, name) in order.iter().enumerate() {
        priority.entry(name.as_slice()).or_insert(index);
    }
    let mut ranks: FxHashMap<InputSectionRef, usize> = FxHashMap::default();
    for (oi, object) in objects.iter().enumerate() {
        for (si, name) in comdat_leaders(object) {
            if let Some(&rank) = priority.get(name) {
                ranks.insert(InputSectionRef::from_indices_unchecked(oi, si), rank);
            }
        }
    }
    if ranks.is_empty() {
        return;
    }
    let name = |input: InputSectionRef| {
        objects[input.object().index()].section_name_at(input.section().index())
    };
    let mut start = 0;
    while start < contributions.len() {
        let (first, out, _) = contributions[start];
        let mut end = start + 1;
        while end < contributions.len()
            && contributions[end].1 == out
            && name(contributions[end].0) == name(first)
        {
            end += 1;
        }
        contributions[start..end]
            .sort_by_key(|&(input, _, _)| ranks.get(&input).copied().unwrap_or(usize::MAX));
        start = end;
    }
}
