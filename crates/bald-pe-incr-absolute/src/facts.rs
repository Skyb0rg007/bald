//! Owner-local facts and exact changed-name deltas.
use bald_coff::CoffObject;
use bald_coff_types::{IMAGE_SYM_ABSOLUTE, IMAGE_SYM_CLASS_EXTERNAL};
use bald_pe_incr_provider_facts::codec::{Alignment, Binding, Definer};
use bald_pe_incr_pseudo_state::View;
use bald_pe_incr_state::state::name_key;
use bald_relink_reuse::Key;
use std::collections::BTreeMap;
pub(crate) fn key(generation: [u8; 16], kind: &[u8], id: u128) -> [u8; 16] {
    let mut key = Key::default();
    key.bytes(b"pe-auto-import-absolute-v1");
    key.bytes(&generation);
    key.bytes(kind);
    key.bytes(&id.to_le_bytes());
    key.finish()
}
pub(crate) fn eligible(view: View<'_>, name: &[u8]) -> bool {
    name != b"@feat.00" && view.aliases().get(name_key(name)).is_some()
}
pub(crate) fn bindings(object: &CoffObject<'_>, view: View<'_>) -> Option<Vec<Binding>> {
    let mut rows = Vec::new();
    for symbol in &object.symbols {
        let name = object.symbol_name(symbol);
        if symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL
            && (symbol.section_number == IMAGE_SYM_ABSOLUTE || symbol.common_size().is_some())
            && eligible(view, name)
        {
            rows.push(Binding {
                key: name_key(name),
                value: symbol.value,
                ty: symbol.sym_type,
                kind: if symbol.section_number == IMAGE_SYM_ABSOLUTE {
                    1
                } else {
                    3
                },
            });
        }
    }
    rows.sort_unstable_by_key(|r| r.key);
    for pair in rows.windows(2) {
        if pair[0].key == pair[1].key && pair[0] != pair[1] {
            return None;
        }
    }
    rows.dedup_by_key(|r| r.key);
    Some(rows)
}
pub(crate) fn alignments(object: &CoffObject<'_>, view: View<'_>) -> Vec<Alignment> {
    let mut values = BTreeMap::<u128, u64>::new();
    for value in object.directive_values(b"aligncomm") {
        if let Some((name, alignment)) = bald_pe_write_symbols::symbols::common_alignment(value)
            .filter(|(name, _)| eligible(view, name))
        {
            values
                .entry(name_key(name))
                .and_modify(|old| *old = (*old).max(alignment))
                .or_insert(alignment);
        }
    }
    values
        .into_iter()
        .map(|(key, value)| Alignment { key, value })
        .collect()
}
pub(crate) fn fixed(object: &CoffObject<'_>, view: View<'_>) -> u64 {
    let directives: Vec<_> = object
        .directives()
        .filter(|(name, value)| {
            !(name.eq_ignore_ascii_case(b"aligncomm")
                && value
                    .and_then(bald_pe_write_symbols::symbols::common_alignment)
                    .is_some_and(|(target, _)| eligible(view, target)))
        })
        .collect();
    bald_pe_incr_refs::policy::invariants_scoped(
        object,
        |symbol, name| {
            (symbol.section_number != IMAGE_SYM_ABSOLUTE && symbol.common_size().is_none())
                || !eligible(view, name)
        },
        &directives,
    )
}
pub(crate) fn definitions(
    object: &CoffObject<'_>,
    owner: u32,
    view: View<'_>,
    guard: u64,
) -> BTreeMap<u128, Definer> {
    let mut rows = BTreeMap::<u128, Definer>::new();
    for s in &object.symbols {
        let name = object.symbol_name(s);
        if s.storage_class != IMAGE_SYM_CLASS_EXTERNAL
            || !(s.section_number > 0
                || s.section_number == IMAGE_SYM_ABSOLUTE
                || s.common_size().is_some())
            || !eligible(view, name)
        {
            continue;
        }
        let row = Definer {
            owner,
            guard,
            kind: if s.section_number == IMAGE_SYM_ABSOLUTE {
                1
            } else if s.section_number > 0 {
                2
            } else {
                3
            },
            value: s.value,
        };
        rows.entry(name_key(name))
            .and_modify(|old| {
                if old.kind != row.kind {
                    old.kind = 2;
                } else if row.kind == 3 {
                    old.value = old.value.max(row.value);
                }
            })
            .or_insert(row);
    }
    rows
}
/// Sorted source facts limit global selection lookups to actual changed names.
fn differences<T: PartialEq>(old: &[T], new: &[T], key: impl Fn(&T) -> u128) -> Vec<(u128, bool)> {
    let (mut before, mut after) = (old.iter().peekable(), new.iter().peekable());
    let mut changed = Vec::new();
    while before.peek().is_some() || after.peek().is_some() {
        let name = before
            .peek()
            .map(|b| key(b))
            .into_iter()
            .chain(after.peek().map(|b| key(b)))
            .min()
            .unwrap();
        let old = before.next_if(|b| key(b) == name);
        let new = after.next_if(|b| key(b) == name);
        if old != new {
            changed.push((name, old.is_some()));
        }
    }
    changed
}
pub(crate) fn delta(old: &[Binding], new: &[Binding]) -> Vec<(u128, bool)> {
    differences(old, new, |b| b.key)
}
pub(crate) fn alignment_delta(old: &[Alignment], new: &[Alignment]) -> Vec<u128> {
    differences(old, new, |b| b.key)
        .into_iter()
        .map(|(key, _)| key)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::delta;
    use bald_pe_incr_provider_facts::codec::Binding;
    #[test]
    fn coalescing_looks_up_only_actual_changed_binding_names() {
        let before: Vec<_> = (0..16384u128)
            .map(|key| Binding {
                key,
                value: 64,
                ty: 0,
                kind: 3,
            })
            .collect();
        let mut after = before.clone();
        after[8191].value = 128;
        assert_eq!(delta(&before, &after), vec![(8191, true)]);
        after.remove(8191);
        after.push(Binding {
            key: 20000,
            value: 1,
            ty: 0,
            kind: 1,
        });
        assert_eq!(delta(&before, &after), vec![(8191, true), (20000, false)]);
        assert!(delta(&before, &before).is_empty());
    }
}
