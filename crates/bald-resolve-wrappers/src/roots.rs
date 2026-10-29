//! Forced real-name aliases retain their literal binding until wrapping is captured.
use bald_input_name::NameHashKeys;
use bald_resolve_types::{Global, RANK_STRONG, RANK_WEAK, Shard, lookup_gidx};
use bald_script_name::Name;

/// Normalize only real aliases. `-u X` must not strengthen a resolved weak X.
/// Calling after `intern` preserves the original weak binding of __wrap_X.
pub fn real(
    shards: &[Shard],
    keys: &NameHashKeys,
    globals: &mut [Global<'_>],
    files: &[bald_input_types::FileRef<'_>],
    roots: &[Name],
    wrap: &[String],
) -> Option<Vec<Name>> {
    if !roots.iter().any(|root| {
        root.strip_prefix(b"__real_")
            .is_some_and(|name| wrap.iter().any(|wrapped| wrapped.as_bytes() == name))
    }) {
        return None;
    }
    Some(
        roots
            .iter()
            .filter_map(|root| {
                let Some(name) = root
                    .strip_prefix(b"__real_")
                    .filter(|name| wrap.iter().any(|wrapped| wrapped.as_bytes() == *name))
                else {
                    return Some(root.clone());
                };
                if let Some(id) = lookup_gidx(shards, keys, name) {
                    if globals[id.index()].rank == RANK_WEAK {
                        globals[id.index()].rank = RANK_STRONG;
                    }
                    return Some(name.into());
                }
                let mut weak = false;
                let mut strong = roots.iter().any(|root| root.as_bytes() == name);
                for file in files {
                    for symbol in &file.symbols[file.first_global..] {
                        if symbol.is_undef() && file.sym_name(symbol) == name {
                            weak |= symbol.binding() == 2;
                            strong |= symbol.binding() != 2;
                        }
                    }
                }
                if weak && !strong {
                    return None;
                }
                if strong {
                    return Some(name.into());
                }
                Some(root.clone())
            })
            .collect(),
    )
}
