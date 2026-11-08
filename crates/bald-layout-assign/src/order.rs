//! LLD's symbol table follows first mention in input order.
use bald_resolve_types::Resolution;
use std::borrow::Cow;

pub fn indices(resolution: &Resolution<'_>) -> Vec<usize> {
    if !resolution.lld_symbol_ranks.is_empty() {
        let mut ordered = vec![usize::MAX; resolution.globals.len()];
        let mut tail = Vec::new();
        for (index, &rank) in resolution.lld_symbol_ranks.iter().enumerate() {
            if rank < ordered.len() {
                ordered[rank] = index;
            } else {
                tail.push(index);
            }
        }
        ordered.retain(|&index| index != usize::MAX);
        ordered.extend(tail);
        return ordered;
    }
    let mut seen = vec![false; resolution.globals.len()];
    let mut ordered = Vec::with_capacity(seen.len());
    for id in resolution.file_globals.iter().flat_map(|ids| ids.iter()) {
        if !std::mem::replace(&mut seen[id.index()], true) {
            ordered.push(id.index());
        }
    }
    ordered.extend((0..seen.len()).filter(|&i| !seen[i]));
    ordered
}

pub fn records<'a, T: Copy>(records: &'a [Option<T>], indices: &[usize]) -> Cow<'a, [Option<T>]> {
    if indices.is_empty() { Cow::Borrowed(records) } else { Cow::Owned(indices.iter().map(|&i| records[i]).collect()) }
}
